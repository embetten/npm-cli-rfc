const { spawn } = require('node:child_process')
const { delimiter, isAbsolute, join } = require('node:path')
const which = require('which')
const { log } = require('proc-log')
const getAuthPermission = require('npm-registry-fetch/lib/auth-permission.js')
const { isPrivate } = require('./config-privacy.js')

const DEFAULT_TIMEOUT = 120_000
const KILL_GRACE = 1_000
const KILL_WAIT = 250
const MAX_RESPONSE_BYTES = 1024 * 1024
const TRUSTED_CONFIG_SOURCES = ['user', 'global', 'builtin']

class CredentialProvider {
  #cache = new Map()
  #config
  #inFlight = new Map()
  #terminations = new Set()
  #shutdown = new AbortController()
  #invoke
  #queue = Promise.resolve()
  #resolveExecutable
  #executables = new Map()
  #loggedExecutables = new Set()
  #trustedPublishing = new Set()

  constructor ({
    config,
    // Tests substitute these dependencies to avoid discovering or launching a real provider.
    invoke = invokeProvider,
    resolveExecutable = resolveProviderExecutable,
  }) {
    this.#config = config
    this.#invoke = invoke
    this.#resolveExecutable = resolveExecutable
    this.authProvider = this.#createAuthProvider()

    for (const source of ['project', 'cli', 'env']) {
      const data = this.#config.data?.get(source)?.data || {}
      for (const key of Object.keys(data)) {
        if (/(?:^|:)credentialProvider/i.test(key)) {
          log.warn('credential-provider', `Ignoring ${key} from untrusted ${source} configuration`)
        }
      }
    }
    for (const source of TRUSTED_CONFIG_SOURCES) {
      for (const key of ['credentialProvider', 'credentialProviderAccountHint']) {
        if (this.#config.get(key, source)) {
          log.warn('credential-provider', `Ignoring unscoped ${key}; bind the setting to a registry`)
        }
      }
    }
  }

  #createAuthProvider () {
    return Object.assign((error, context) => this.#provide(error, context), {
      isConfigured: context => this.isConfigured(context),
      getScope: ({ uri }) => this.#findConfiguration(uri)?.registry,
      getCached: context => {
        const auth = this.getCached(withPermission(context))
        return auth ? toForceAuth(auth) : undefined
      },
      invalidate: context => {
        const cached = this.getCached(withPermission(context))
        if (context.auth && (!cached || !matchesAuth(cached, context.auth))) {
          return
        }
        this.#evict(this.#findConfiguration(context.uri))
      },
      useTrustedPublishing: ({ registry }) => {
        this.#evict(this.#findConfiguration(registry))
        const base = new URL(registry)
        base.pathname = base.pathname.replace(/\/?$/, '/')
        this.#trustedPublishing.add(base.href)
        return () => this.#trustedPublishing.delete(base.href)
      },
    })
  }

  isConfigured ({ uri }, { validate = true } = {}) {
    return (validate ? this.#resolveConfiguration(uri) : this.#findConfiguration(uri)) !== null
  }

  getCached (context) {
    const configuration = this.#resolveConfiguration(context.uri)
    if (!configuration) {
      return null
    }
    const executable = this.#executables.get(configuration.provider)
    return this.#cache.get(cacheKey(configuration, context.permission, executable))?.auth || null
  }

  async get (context) {
    const configuration = this.#resolveConfiguration(context.uri)
    if (!configuration) {
      return { fallback: true }
    }
    this.#shutdown.signal.throwIfAborted()
    context.signal?.throwIfAborted()
    const key = cacheKey(configuration, context.permission, configuration.provider)

    const existing = this.#inFlight.get(key)
    if (existing && !existing.controller.signal.aborted) {
      return this.#waitFor(existing, context.signal)
    }

    if (!context.retry) {
      const cached = this.getCached(context)
      if (cached) {
        return { auth: cached }
      }
    }

    const pending = { controller: new AbortController(), waiters: 0 }
    const signal = AbortSignal.any([pending.controller.signal, this.#shutdown.signal])
    log.silly('credential-provider', `queued ${context.permission} credentials for ${configuration.registry}`)
    pending.request = this.#serialize(async () => {
      signal.throwIfAborted()
      if (context.retry) {
        const cached = this.getCached(context)
        if (cached && context.auth && !matchesAuth(cached, context.auth)) {
          return { auth: cached }
        }
        // A preceding refresh may already have evicted every old permission variant.
        if (!context.auth || cached) {
          this.#evict(configuration)
        }
      }
      const { auth } = await this.#request(configuration, { ...context, kind: 'get', signal })
      const executable = this.#executables.get(configuration.provider)
      this.#cache.set(cacheKey(configuration, context.permission, executable), {
        registry: configuration.registry,
        executable,
        auth,
      })
      return { auth }
    })
      .finally(() => {
        if (this.#inFlight.get(key) === pending) {
          this.#inFlight.delete(key)
        }
      })
    this.#inFlight.set(key, pending)
    return this.#waitFor(pending, context.signal)
  }

  async #waitFor (pending, requestSignal) {
    pending.waiters++
    try {
      if (!requestSignal) {
        return await pending.request
      }
      const signal = AbortSignal.any([requestSignal, this.#shutdown.signal])
      let abort
      const canceled = new Promise((resolve, reject) => {
        abort = () => reject(signal.reason)
        signal.addEventListener('abort', abort, { once: true })
      })
      try {
        return await Promise.race([pending.request, canceled])
      } finally {
        signal.removeEventListener('abort', abort)
      }
    } finally {
      if (--pending.waiters === 0) {
        pending.controller.abort()
      }
    }
  }

  cancel () {
    this.#shutdown.abort(providerError('canceled', 'Credential provider request was canceled'))
    return Promise.all(this.#terminations)
  }

  async #provide (error, context) {
    const providerContext = withPermission(context)
    if (error?.statusCode !== 401 || !this.isConfigured(providerContext)) {
      return
    }
    this.#shutdown.signal.throwIfAborted()
    context.signal?.throwIfAborted()

    const cached = this.getCached(providerContext)
    const rejected = context.auth
    if (cached && rejected && !matchesAuth(cached, rejected)) {
      return toForceAuth(cached)
    }
    const result = await this.get({
      ...providerContext,
      retry: Boolean(rejected?.token || rejected?.auth),
    })
    if (result.auth) {
      return toForceAuth(result.auth)
    }
  }

  #findConfiguration (uri) {
    const candidates = registryConfigCandidates(uri)
    if (candidates.some(({ registry }) => this.#trustedPublishing.has(registry))) {
      return null
    }
    for (const { key, registry } of candidates) {
      const provider = this.#trustedValue(`${key}:credentialProvider`)
      if (provider !== undefined && provider !== null) {
        return {
          registry,
          provider,
          accountHint: this.#trustedValue(`${key}:credentialProviderAccountHint`),
          timeout: Number(this.#trustedValue(`${key}:credentialProviderTimeoutMs`) ??
            this.#trustedValue('credentialProviderTimeoutMs') ?? DEFAULT_TIMEOUT),
        }
      }
    }
    return null
  }

  #resolveConfiguration (uri) {
    const configuration = this.#findConfiguration(uri)
    if (configuration) {
      this.#validate(configuration, uri)
    }
    return configuration
  }

  #validate (configuration, uri) {
    if (typeof configuration.provider !== 'string' || !configuration.provider.trim()) {
      throw providerError('invalid-executable', 'Credential provider must be a non-empty executable name or absolute path')
    }
    if (new URL(uri).protocol !== 'https:') {
      throw providerError('insecure-registry', 'Credential providers require an HTTPS registry')
    }
    if (!Number.isInteger(configuration.timeout) ||
      configuration.timeout <= 0 || configuration.timeout > 2 ** 31 - 1) {
      throw providerError('invalid-timeout', 'credentialProviderTimeoutMs must be a positive 32-bit integer')
    }
  }

  #evict (configuration) {
    if (!configuration) {
      return
    }
    const executable = this.#executables.get(configuration.provider)
    for (const [key, value] of this.#cache) {
      if (value.registry === configuration.registry && value.executable === executable) {
        this.#cache.delete(key)
      }
    }
  }

  async login (context) {
    const configuration = this.#resolveConfiguration(context.uri)
    if (!configuration) {
      return false
    }
    await this.#serialize(() => this.#request(configuration, { ...context, kind: 'login' }))
    this.#evict(configuration)
    return true
  }

  async logout (context) {
    const configuration = this.#findConfiguration(context.uri)
    if (!configuration) {
      return false
    }
    try {
      this.#validate(configuration, context.uri)
      await this.#serialize(() => this.#request(configuration, { ...context, kind: 'logout' }))
    } catch (error) {
      if (context.signal?.aborted || isAbortError(error)) {
        throw error
      }
      log.warn('credential-provider', `Logout failed for ${configuration.registry} (${error.kind || error.code}); provider-managed credentials may remain`)
    } finally {
      this.#evict(configuration)
    }
    return true
  }

  async #request (configuration, context) {
    const signal = context.signal
      ? AbortSignal.any([context.signal, this.#shutdown.signal])
      : this.#shutdown.signal
    signal.throwIfAborted()
    const request = buildRequest(configuration, context, {
      logLevel: this.#config.get('loglevel'),
      network: this.#networkConfig(),
      interactive: context.kind === 'logout' ? undefined : this.#config.get('interactive'),
    })
    const executable = await this.#executableFor(configuration.provider)
    signal.throwIfAborted()
    const operation = request.kind === 'get'
      ? `${request.retry ? 'refreshing' : 'acquiring'} ${request.permission} credentials`
      : request.kind
    log.info('credential-provider', `${operation} for ${configuration.registry}`)
    const response = await this.#invoke(
      executable,
      request,
      configuration.timeout,
      signal,
      undefined,
      {
        onTerminate: termination => {
          this.#terminations.add(termination)
          termination.then(() => this.#terminations.delete(termination))
            .catch(error => {
              this.#terminations.delete(termination)
              log.error('credential-provider', 'Failed to stop credential provider', error)
            })
        },
      }
    )
    signal.throwIfAborted()
    const result = validateResponse(response, context.kind)
    if (result.error) {
      const guidance = result.error.kind === 'version-not-supported'
        ? ' Update npm or the credential provider to a compatible protocol version.' : ''
      throw providerError(result.error.kind, result.error.message + guidance)
    }
    return result
  }

  async #executableFor (provider) {
    let executable = this.#executables.get(provider)
    if (!executable) {
      executable = await this.#resolveExecutable(provider)
      this.#executables.set(provider, executable)
    }
    if (!this.#loggedExecutables.has(executable)) {
      log.verbose('credential-provider', `using ${executable}`)
      this.#loggedExecutables.add(executable)
    }
    return executable
  }

  #networkConfig () {
    return Object.fromEntries([
      ['httpsProxy', this.#trustedValue('https-proxy', ['user', 'global'])],
      ['httpProxy', this.#trustedValue('proxy', ['user', 'global'])],
      ['noProxy', this.#trustedValue('noproxy', ['user', 'global'])],
      ['strictSsl', this.#trustedValue('strict-ssl', ['user', 'global'])],
      ['caFile', this.#trustedValue('cafile', ['user', 'global'])],
    ].filter(([, value]) => value !== undefined && value !== null))
  }

  #serialize (fn) {
    const result = this.#queue.then(fn, fn)
    this.#queue = result.catch(() => {})
    return result
  }

  #trustedValue (key, sources = TRUSTED_CONFIG_SOURCES) {
    for (const source of sources) {
      const value = this.#config.get(key, source)
      if (value !== undefined) {
        return value
      }
    }
  }
}

const cacheKey = (configuration, permission, executable) =>
  `${executable}\0${configuration.registry}\0${permission}`

const withPermission = context => ({
  ...context,
  permission: getAuthPermission(context.method, context.permission),
})

const isAbortError = error =>
  error.kind === 'canceled' || error.code === 'ABORT_ERR' || error.name === 'AbortError'

const buildRequest = ({ registry, accountHint }, { kind, retry, permission }, {
  logLevel,
  network,
  interactive,
}) => {
  const request = { versions: [1], kind, registry, logLevel }
  if (Object.keys(network).length) {
    request.network = network
  }
  if (kind !== 'logout') {
    request.interactive = interactive ?? true
    request.retry = kind === 'login' || Boolean(retry)
    if (accountHint) {
      request.accountHint = accountHint
    }
  }
  if (kind === 'get') {
    request.permission = permission
  }
  return request
}

const toForceAuth = auth => {
  if (auth?.type === 'bearer' && auth.token) {
    return { token: auth.token }
  }

  if (auth?.type === 'basic') {
    return {
      auth: Buffer.from(`${auth.username}:${auth.password}`, 'utf8').toString('base64'),
    }
  }

  return {}
}

const matchesAuth = (auth, rejected) => {
  const cached = toForceAuth(auth)
  return cached.token === rejected.token && cached.auth === rejected.auth
}

const registryConfigCandidates = uri => {
  const parsed = new URL(uri)
  const candidates = []
  const segments = parsed.pathname.split('/').filter(Boolean)

  for (let length = segments.length; length >= 0; length--) {
    const pathname = length ? `/${segments.slice(0, length).join('/')}` : ''
    const key = `//${parsed.host}${pathname}`
    candidates.push({
      key,
      registry: `${parsed.protocol}//${parsed.host}${pathname}/`,
    })
    candidates.push({
      key: `${key}/`,
      registry: `${parsed.protocol}//${parsed.host}${pathname}/`,
    })
  }
  return candidates
}

const resolveProviderExecutable = async provider => {
  if (typeof provider !== 'string' || !provider.trim() ||
    (!isAbsolute(provider) && (provider.includes('/') || provider.includes('\\')))) {
    throw providerError('invalid-executable', `Credential provider must be an absolute path or bare executable name: ${provider}`)
  }

  const candidates = isAbsolute(provider) ? [provider] : (process.env.PATH || '')
    .split(delimiter)
    .map(entry => /^".*"$/.test(entry) ? entry.slice(1, -1) : entry)
    .filter(entry => isAbsolute(entry))
    .map(entry => join(entry, provider))

  // Resolve only absolute candidates: which otherwise implicitly searches CWD on Windows.
  for (const candidate of candidates) {
    const executable = await which(candidate, { nothrow: true })
    if (!executable) {
      continue
    }
    if (process.platform === 'win32' && /\.(cmd|bat)$/i.test(executable)) {
      throw providerError('invalid-executable', 'Windows credential providers require a directly executable launcher, not .cmd or .bat')
    }
    return executable
  }
  throw providerError('invalid-executable', `Credential provider executable not found: ${provider}`)
}

const providerEnvironment = (env = process.env) => Object.fromEntries(
  Object.entries(env).filter(([key, value]) => {
    if (!/^npm_config_/i.test(key)) {
      return true
    }
    const configKey = key.slice('npm_config_'.length).toLowerCase()
      .replace(/authtoken$/, 'authToken')
    return !['otp', 'proxy', 'https_proxy', 'https-proxy'].includes(configKey) &&
      !isPrivate(configKey, value)
  })
)

const invokeProvider = (
  executable, request, timeout, signal, spawnProcess = spawn, { onTerminate } = {}
) => new Promise((resolve, reject) => {
  const child = spawnProcess(executable, [], {
    shell: false,
    stdio: ['pipe', 'pipe', 'inherit'],
    env: providerEnvironment(),
  })
  const chunks = []
  let responseBytes = 0
  let settled = false
  let terminationError
  let killTimer
  let killWaitTimer
  let resolveTermination
  const termination = new Promise(resolveCleanup => {
    resolveTermination = resolveCleanup
  })

  const finishTermination = () => {
    clearTimeout(killTimer)
    clearTimeout(killWaitTimer)
    resolveTermination()
  }

  const finish = (error, value) => {
    if (settled) {
      return
    }
    settled = true
    clearTimeout(timer)
    if (!terminationError) {
      finishTermination()
    }
    signal?.removeEventListener('abort', abort)
    error ? reject(error) : resolve(value)
  }

  const terminate = error => {
    if (settled || terminationError) {
      return
    }
    terminationError = error
    onTerminate?.(termination)
    child.kill('SIGTERM')
    child.stdin.destroy?.()
    child.stdout.destroy()
    killTimer = setTimeout(() => {
      child.kill('SIGKILL')
      killWaitTimer = setTimeout(finishTermination, KILL_WAIT)
    }, KILL_GRACE)
    finish(error)
  }

  const abort = () => terminate(signal.reason || providerError(
    'canceled', 'Credential provider request was canceled'))

  const timer = setTimeout(() => {
    terminate(providerError('timeout', `Credential provider timed out after ${timeout}ms`))
  }, timeout)

  child.on('error', error => finish(error))
  child.stdin.on('error', error => terminate(
    providerError('provider-io', `Could not write to credential provider: ${error.message}`)
  ))
  child.stdout.on('error', error => terminate(
    providerError('provider-io', `Could not read from credential provider: ${error.message}`)
  ))
  child.stdout.on('data', chunk => {
    if (terminationError) {
      return
    }
    responseBytes += chunk.length
    if (responseBytes > MAX_RESPONSE_BYTES) {
      terminate(providerError('invalid-response', 'Credential provider response exceeded 1 MiB'))
      return
    }
    chunks.push(chunk)
  })
  child.on('close', code => {
    if (terminationError) {
      finishTermination()
      finish(terminationError)
      return
    }
    if (code !== 0) {
      finish(providerError('provider-exit', `Credential provider exited with code ${code}`))
      return
    }
    let value
    try {
      value = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))
    } catch {
      finish(providerError('invalid-response', 'Credential provider returned invalid UTF-8'))
      return
    }
    let response
    try {
      response = JSON.parse(value)
    } catch {
      finish(providerError('invalid-response', 'Credential provider returned invalid JSON'))
      return
    }
    finish(null, response)
  })
  child.on('exit', finishTermination)

  signal?.addEventListener('abort', abort, { once: true })
  if (signal?.aborted) {
    abort()
  }

  child.stdin.end(JSON.stringify(request))
})

const validateResponse = (response, kind = 'get') => {
  if (!response || typeof response !== 'object' || Array.isArray(response) ||
    Object.keys(response).length !== 1) {
    throw providerError('invalid-response', 'Credential provider must return exactly one ok or err object')
  }
  if (response.err && !Array.isArray(response.err) &&
    ['url-not-supported', 'version-not-supported', 'operation-not-supported', 'other']
      .includes(response.err.kind) && typeof response.err.message === 'string') {
    return { error: response.err }
  }
  if (!response.ok || response.ok.v !== 1 || response.ok.kind !== kind) {
    throw providerError('invalid-response', 'Credential provider returned an invalid response')
  }

  if (kind !== 'get') {
    if (Object.keys(response.ok).some(key => !['v', 'kind'].includes(key))) {
      throw providerError('invalid-response', 'Credential provider must not return credentials for login or logout')
    }
    return {}
  }

  const auth = response.ok.auth
  if (auth?.type === 'bearer' && typeof auth.token === 'string' && auth.token) {
    return { auth }
  }
  if (
    auth?.type === 'basic' &&
    typeof auth.username === 'string' &&
    typeof auth.password === 'string'
  ) {
    return { auth }
  }
  throw providerError('invalid-response', 'Credential provider returned invalid credentials')
}

const providerError = (kind, message) => Object.assign(new Error(message), {
  code: 'ECREDENTIALPROVIDER',
  kind,
})

module.exports = {
  CredentialProvider,
  invokeProvider,
  providerEnvironment,
  registryConfigCandidates,
  resolveProviderExecutable,
  validateResponse,
}
