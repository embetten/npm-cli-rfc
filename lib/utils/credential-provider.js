const { spawn } = require('node:child_process')
const { delimiter, isAbsolute } = require('node:path')
const which = require('which')
const { log } = require('proc-log')

const DEFAULT_TIMEOUT = 120_000
const KILL_GRACE = 5_000
const MAX_RESPONSE_BYTES = 1024 * 1024
const TRUSTED_CONFIG_SOURCES = ['user', 'global']

class CredentialProvider {
  #cache = new Map()
  #config
  #inFlight = new Map()
  #invoke
  #queue = Promise.resolve()
  #resolveExecutable

  constructor ({
    config,
    invoke = invokeProvider,
    resolveExecutable = resolveProviderExecutable,
  }) {
    this.#config = config
    this.#invoke = invoke
    this.#resolveExecutable = resolveExecutable
    this.authProvider = (error, context) => this.#provide(error, context)
    this.authProvider.isConfigured = context => this.isConfigured(context)
  }

  isConfigured ({ uri }) {
    return this.#findConfiguration(uri) !== null
  }

  getCached (context) {
    const configuration = this.#findConfiguration(context.uri)
    if (!configuration) {
      return null
    }
    const registry = registryForContext(context, configuration)
    return this.#cache.get(cacheKey({ ...context, configuration, registry }))?.auth || null
  }

  async get (context) {
    const configuration = this.#findConfiguration(context.uri)
    if (!configuration) {
      return { fallback: true }
    }
    const registry = registryForContext(context, configuration)
    const key = cacheKey({ ...context, configuration, registry })

    if (this.#inFlight.has(key)) {
      return this.#inFlight.get(key)
    }

    if (!context.retry) {
      const cached = this.getCached({ ...context, registry })
      if (cached) {
        return { auth: cached }
      }
    }

    const request = this.#serialize(async () => {
      if (context.retry) {
        for (const [cacheEntryKey, value] of this.#cache) {
          if (value.registry === registry) {
            this.#cache.delete(cacheEntryKey)
          }
        }
      }
      return this.#getFromProviders(configuration, context)
    })
      .finally(() => this.#inFlight.delete(key))
    this.#inFlight.set(key, request)
    return request
  }

  async #provide (error, context) {
    const providerContext = withPermission(context)
    if (!this.isConfigured(providerContext)) {
      return
    }

    const cached = this.getCached(providerContext)
    const result = await this.get({
      ...providerContext,
      retry: error?.statusCode === 403 && Boolean(cached),
    })
    if (result.auth) {
      return toForceAuth(result.auth)
    }
  }

  #findConfiguration (uri) {
    for (const { key, registry } of registryConfigCandidates(uri)) {
      const providers = this.#trustedValue(`${key}:credentialProvider`)
      if (providers) {
        return {
          registry,
          providers: providers.split(',').map(value => value.trim()).filter(Boolean),
          accountHint: this.#trustedValue(`${key}:credentialProviderAccountHint`),
          timeout: Number(this.#trustedValue(`${key}:credentialProviderTimeoutMs`) ||
            this.#trustedValue('credentialProviderTimeoutMs') || DEFAULT_TIMEOUT),
        }
      }
    }
    return null
  }

  async #getFromProviders (configuration, context) {
    const registry = registryForContext(context, configuration)
    const request = {
      v: 1,
      kind: 'get',
      registry,
      permission: context.permission,
      interactive: true,
      retry: Boolean(context.retry),
      logLevel: this.#config.get('loglevel'),
      network: this.#networkConfig(),
    }
    if (configuration.accountHint) {
      request.accountHint = configuration.accountHint
    }
    if (Object.keys(request.network).length === 0) {
      delete request.network
    }

    for (const provider of configuration.providers) {
      const executable = await this.#resolveExecutable(provider)
      log.verbose('credential-provider', `using ${executable}`)
      const response = await this.#invoke(
        executable, request, configuration.timeout, context.signal)
      const result = parseResponse(response)

      if (result.error?.kind === 'url-not-supported') {
        continue
      }
      if (result.error) {
        throw providerError(result.error.kind, result.error.message)
      }

      this.#cache.set(cacheKey({ ...context, configuration, registry }), {
        registry,
        provider: executable,
        auth: result.auth,
      })
      return { auth: result.auth }
    }

    log.warn('credential-provider', `No configured provider supports ${configuration.registry}; using legacy credentials`)
    return { fallback: true }
  }

  #networkConfig () {
    return Object.fromEntries([
      ['httpsProxy', this.#trustedValue('https-proxy')],
      ['httpProxy', this.#trustedValue('proxy')],
      ['noProxy', this.#trustedValue('noproxy')],
      ['strictSsl', this.#trustedValue('strict-ssl')],
      ['caFile', this.#trustedValue('cafile')],
    ].filter(([, value]) => value !== undefined && value !== null))
  }

  #serialize (fn) {
    const result = this.#queue.then(fn, fn)
    this.#queue = result.catch(() => {})
    return result
  }

  #trustedValue (key) {
    for (const source of TRUSTED_CONFIG_SOURCES) {
      const value = this.#config.get(key, source)
      if (value !== undefined) {
        return value
      }
    }
  }
}

const cacheKey = ({ configuration, registry, permission }) =>
  `${configuration.registry}\0${registry}\0${permission}`

const registryForContext = (context, configuration) => {
  if (!context.registry) {
    return configuration.registry
  }

  const uri = new URL(context.uri)
  const registry = new URL(context.registry)
  return uri.origin === registry.origin ? context.registry : configuration.registry
}

const withPermission = context => ({
  ...context,
  permission: context.permission ||
    (context.method === 'GET' || context.method === 'HEAD' ? 'read-only' : 'read-write'),
})

const toForceAuth = auth => {
  if (auth?.type === 'bearer' && auth.token) {
    return { token: auth.token }
  }

  if (auth?.type === 'basic' && auth.username && auth.password) {
    return {
      auth: Buffer.from(`${auth.username}:${auth.password}`, 'utf8').toString('base64'),
    }
  }

  return {}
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
  if (!provider || (!isAbsolute(provider) && (provider.includes('/') || provider.includes('\\')))) {
    throw providerError('invalid-executable', `Credential provider must be an absolute path or bare executable name: ${provider}`)
  }

  if (isAbsolute(provider)) {
    return which(provider)
  }

  const safePath = (process.env.PATH || '')
    .split(delimiter)
    .filter(entry => entry && isAbsolute(entry))
    .join(delimiter)

  return which(provider, { path: safePath })
}

const invokeProvider = (
  executable, request, timeout, signal, spawnProcess = spawn
) => new Promise((resolve, reject) => {
  const child = spawnProcess(executable, [], {
    shell: false,
    stdio: ['pipe', 'pipe', 'inherit'],
  })
  const chunks = []
  let responseBytes = 0
  let settled = false
  let terminationError
  let killTimer

  const finish = (error, value) => {
    if (settled) {
      return
    }
    settled = true
    clearTimeout(timer)
    clearTimeout(killTimer)
    signal?.removeEventListener('abort', abort)
    error ? reject(error) : resolve(value)
  }

  const terminate = error => {
    if (settled || terminationError) {
      return
    }
    terminationError = error
    child.kill()
    killTimer = setTimeout(() => child.kill('SIGKILL'), KILL_GRACE)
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
      finish(terminationError)
      return
    }
    if (code !== 0) {
      finish(providerError('provider-exit', `Credential provider exited with code ${code}`))
      return
    }
    finish(null, Buffer.concat(chunks).toString('utf8'))
  })

  signal?.addEventListener('abort', abort, { once: true })
  if (signal?.aborted) {
    abort()
  }

  child.stdin.end(JSON.stringify(request))
})

const parseResponse = value => {
  let response
  try {
    response = typeof value === 'string' ? JSON.parse(value) : value
  } catch {
    throw providerError('invalid-response', 'Credential provider returned invalid JSON')
  }

  if (response?.Err?.kind && response.Err.message) {
    return { error: response.Err }
  }
  if (response?.Ok?.kind !== 'get') {
    throw providerError('invalid-response', 'Credential provider returned an invalid response')
  }

  const auth = response.Ok.auth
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
  parseResponse,
  registryConfigCandidates,
  resolveProviderExecutable,
}
