const t = require('tap')
const { EventEmitter } = require('node:events')
const { PassThrough } = require('node:stream')
const nock = require('nock')
const npmFetch = require('npm-registry-fetch')
const {
  CredentialProvider,
  invokeProvider,
} = require('../../../lib/utils/credential-provider.js')

const registryOne = 'https://registry.example.test/feed/'
const registryTwo = 'https://registry.example.test/other/'
const providerKeyOne = '//registry.example.test/feed:credentialProvider'
const providerKeyTwo = '//registry.example.test/other:credentialProvider'
const hostProviderKey = '//registry.example.test/:credentialProvider'

const config = sources => ({
  get: (key, source) => source ? sources[source]?.[key] : sources.effective?.[key],
})

const ok = token => ({
  ok: {
    v: 1,
    kind: 'get',
    auth: { type: 'bearer', token },
  },
})

const mockChild = ({ stdinError, ignoreTerm = false } = {}) => {
  const child = new EventEmitter()
  child.stdin = new EventEmitter()
  child.stdin.end = () => {
    if (stdinError) {
      queueMicrotask(() => child.stdin.emit('error', stdinError))
    }
  }
  child.stdin.destroy = () => {}
  child.stdout = new PassThrough()
  child.kills = []
  child.kill = signal => {
    const sentSignal = signal || 'SIGTERM'
    child.kills.push(sentSignal)
    if (!ignoreTerm || sentSignal === 'SIGKILL') {
      queueMicrotask(() => {
        child.emit('exit', null, sentSignal)
        child.emit('close', null)
      })
    }
    return true
  }
  return child
}

t.test('provider timeout rejects without waiting for the process to close', async t => {
  const child = mockChild()
  await t.rejects(invokeProvider('provider', {}, 1, undefined, () => child), {
    code: 'ECREDENTIALPROVIDER',
    kind: 'timeout',
  })
  t.same(child.kills, ['SIGTERM'])
})

t.test('provider stdin errors terminate the process', async t => {
  const child = mockChild({ stdinError: new Error('pipe closed') })
  await t.rejects(invokeProvider('provider', {}, 1_000, undefined, () => child), {
    code: 'ECREDENTIALPROVIDER',
    kind: 'provider-io',
  })
  t.same(child.kills, ['SIGTERM'])
})

t.test('provider cancellation terminates the process without waiting for close', async t => {
  const child = mockChild()
  const controller = new AbortController()
  const result = invokeProvider('provider', {}, 1_000, controller.signal, () => child)
  controller.abort(new Error('canceled by caller'))

  await t.rejects(result, { message: 'canceled by caller' })
  t.same(child.kills, ['SIGTERM'])
})

t.test('provider timeout closes pipes and force-kills a provider that ignores SIGTERM', async t => {
  const child = mockChild({ ignoreTerm: true })
  let termination

  await t.rejects(
    invokeProvider('provider', {}, 1, undefined, () => child, {
      onTerminate: cleanup => {
        termination = cleanup
      },
    }),
    { kind: 'timeout' }
  )

  t.same(child.kills, ['SIGTERM'], 'request fails before the grace period expires')
  t.equal(child.stdout.destroyed, true, 'the parent closes stdout instead of waiting for descendants')
  await termination
  t.same(child.kills, ['SIGTERM', 'SIGKILL'], 'the process is force-killed after the grace period')
})

t.test('project config cannot activate a provider', async t => {
  const provider = new CredentialProvider({
    config: config({
      project: { [providerKeyOne]: 'project-provider' },
      effective: { loglevel: 'info' },
    }),
    invoke: async () => ok('unused'),
    resolveExecutable: async value => value,
  })

  t.equal(provider.isConfigured({ uri: registryOne }), false)
  t.same(await provider.get({
    uri: registryOne,
    registry: registryOne,
    permission: 'read-only',
  }), { fallback: true })
})

t.test('coalesces matching requests and caches the result', async t => {
  let invocations = 0
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async () => {
      invocations++
      await new Promise(resolve => setImmediate(resolve))
      return ok('coalesced-token')
    },
    resolveExecutable: async value => value,
  })
  const context = {
    uri: `${registryOne}package`,
    registry: registryOne,
    permission: 'read-only',
    retry: false,
  }

  const [first, second] = await Promise.all([provider.get(context), provider.get(context)])
  t.same(first, second)
  t.equal(invocations, 1)
  t.same(provider.getCached({
    ...context,
    registry: 'https://registry.example.test/',
  }), { type: 'bearer', token: 'coalesced-token' })
  t.same(provider.getCached(context), { type: 'bearer', token: 'coalesced-token' })
  await provider.get(context)
  t.equal(invocations, 1, 'cached credential avoids another invocation')
})

t.test('selects the most specific provider and caches by its configured registry', async t => {
  const invocations = []
  const provider = new CredentialProvider({
    config: config({
      user: {
        [hostProviderKey]: 'host-provider',
        [providerKeyOne]: 'feed-provider',
      },
      effective: { loglevel: 'info' },
    }),
    invoke: async (executable, request) => {
      invocations.push({ executable, registry: request.registry })
      return ok(`${executable}:${request.registry}`)
    },
    resolveExecutable: async value => value,
  })
  const feedContext = {
    uri: `${registryOne}package`,
    registry: registryOne,
    permission: 'read-only',
  }
  const otherContext = {
    uri: `${registryTwo}package`,
    registry: registryTwo,
    permission: 'read-only',
  }
  const cacheRegistry = 'https://registry.example.test/cache/'
  const cacheContext = {
    uri: `${cacheRegistry}package`,
    registry: cacheRegistry,
    permission: 'read-only',
  }

  t.equal((await provider.get(feedContext)).auth.token, `feed-provider:${registryOne}`)
  t.equal((await provider.get(otherContext)).auth.token, 'host-provider:https://registry.example.test/')
  t.equal((await provider.get(cacheContext)).auth.token, 'host-provider:https://registry.example.test/')
  await provider.get(otherContext)
  await provider.get(cacheContext)
  t.same(invocations, [
    { executable: 'feed-provider', registry: registryOne },
    { executable: 'host-provider', registry: 'https://registry.example.test/' },
  ])
})

t.test('does not use a cross-origin fetch registry for provider context', async t => {
  let providerRequest
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'feed-provider' },
      effective: { loglevel: 'info' },
    }),
    invoke: async (executable, request) => {
      providerRequest = request
      return ok('provider-token')
    },
    resolveExecutable: async value => value,
  })
  const context = {
    uri: `${registryOne}package`,
    registry: 'https://attacker.example.test/',
    permission: 'read-only',
  }

  await provider.get(context)
  t.equal(providerRequest.registry, registryOne)
  t.same(provider.getCached(context), { type: 'bearer', token: 'provider-token' })
})

t.test('isolates caches selected by different provider configurations', async t => {
  const invocations = []
  const provider = new CredentialProvider({
    config: config({
      user: {
        [providerKeyOne]: 'feed-provider',
        [providerKeyTwo]: 'other-provider',
      },
      effective: { loglevel: 'info' },
    }),
    invoke: async executable => {
      invocations.push(executable)
      return ok(`${executable}-token`)
    },
    resolveExecutable: async value => value,
  })
  const sharedRegistry = 'https://registry.example.test/'

  await provider.get({ uri: registryOne, registry: sharedRegistry, permission: 'read-only' })
  await provider.get({ uri: registryTwo, registry: sharedRegistry, permission: 'read-only' })
  t.same(invocations, ['feed-provider', 'other-provider'])
})

t.test('serializes provider processes across registries', async t => {
  let active = 0
  let maxActive = 0
  const provider = new CredentialProvider({
    config: config({
      user: {
        [providerKeyOne]: 'provider-one',
        [providerKeyTwo]: 'provider-two',
      },
      effective: { loglevel: 'info' },
    }),
    invoke: async executable => {
      active++
      maxActive = Math.max(maxActive, active)
      await new Promise(resolve => setImmediate(resolve))
      active--
      return ok(executable)
    },
    resolveExecutable: async value => value,
  })

  await Promise.all([
    provider.get({ uri: registryOne, registry: registryOne, permission: 'read-only' }),
    provider.get({ uri: registryTwo, registry: registryTwo, permission: 'read-only' }),
  ])
  t.equal(maxActive, 1)
})

t.test('unsupported URLs fail without chaining or legacy fallback', async t => {
  const invocations = []
  const provider = new CredentialProvider({
    config: config({
      global: { [providerKeyOne]: 'first' },
      effective: { loglevel: 'info' },
    }),
    invoke: async executable => {
      invocations.push(executable)
      return executable === 'first'
        ? { err: { kind: 'url-not-supported', message: 'not mine' } }
        : ok('fallback-token')
    },
    resolveExecutable: async value => value,
  })

  await t.rejects(provider.get({
    uri: registryOne,
    registry: registryOne,
    permission: 'read-only',
  }), { code: 'ECREDENTIALPROVIDER', kind: 'url-not-supported' })
  t.same(invocations, ['first'])
})

t.test('retry evicts every permission variant', async t => {
  const requests = []
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async (executable, request) => {
      requests.push(request)
      return ok(`token-${requests.length}`)
    },
    resolveExecutable: async value => value,
  })
  const base = { uri: registryOne, registry: registryOne }

  await provider.get({ ...base, permission: 'read-only', retry: false })
  await provider.get({ ...base, permission: 'read-write', retry: false })
  await provider.get({ ...base, permission: 'read-only', retry: true })
  await provider.get({ ...base, permission: 'read-write', retry: false })

  t.equal(requests.length, 4)
  t.equal(requests[2].retry, true)
})

t.test('does not downgrade on provider failure', async t => {
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async () => ({ err: { kind: 'other', message: 'authentication failed' } }),
    resolveExecutable: async value => value,
  })

  await t.rejects(provider.get({
    uri: registryOne,
    registry: registryOne,
    permission: 'read-only',
  }), {
    code: 'ECREDENTIALPROVIDER',
    kind: 'other',
  })
})

t.test('auth provider acquires and applies bearer credentials', async t => {
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async () => ok('provider-token'),
    resolveExecutable: async value => value,
  })
  const context = { uri: `${registryOne}package`, registry: registryOne, method: 'GET' }

  t.same(await provider.authProvider({ statusCode: 401 }, context), {
    token: 'provider-token',
  })
  t.same(await provider.authProvider({ statusCode: 401 }, context), {
    token: 'provider-token',
  })
})

t.test('auth provider converts basic credentials', async t => {
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async () => ({
      ok: {
        v: 1,
        kind: 'get',
        auth: { type: 'basic', username: 'user', password: 'password' },
      },
    }),
    resolveExecutable: async value => value,
  })
  const context = { uri: registryOne, registry: registryOne, method: 'POST' }
  t.same(await provider.authProvider({ statusCode: 401 }, context), {
    auth: Buffer.from('user:password').toString('base64'),
  })
})

t.test('auth provider never falls back when a selected provider declines the URL', async t => {
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async () => ({ err: { kind: 'url-not-supported', message: 'not mine' } }),
    resolveExecutable: async value => value,
  })
  const context = { uri: registryOne, registry: registryOne, method: 'GET' }
  await t.rejects(provider.authProvider({ statusCode: 401 }, context), {
    code: 'ECREDENTIALPROVIDER',
    kind: 'url-not-supported',
  })
})

t.test('auth provider refreshes rejected cached credentials after 401', async t => {
  const requests = []
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async (executable, request) => {
      requests.push(request)
      return ok(`token-${requests.length}`)
    },
    resolveExecutable: async value => value,
  })
  const context = { uri: registryOne, registry: registryOne, method: 'GET' }
  await provider.authProvider({ statusCode: 401 }, context)
  const refreshed = await provider.authProvider({ statusCode: 401 }, {
    ...context,
    auth: { token: 'token-1' },
  })

  t.same(refreshed, { token: 'token-2' })
  t.equal(requests[1].retry, true)
})

t.test('provider network settings come only from trusted config sources', async t => {
  let providerRequest
  const provider = new CredentialProvider({
    config: config({
      user: {
        [providerKeyOne]: 'provider-one',
        'https-proxy': 'https://trusted-proxy.example.test',
        'strict-ssl': true,
        cafile: 'C:\\trusted\\ca.pem',
      },
      project: {
        'https-proxy': 'https://project-proxy.example.test',
        'strict-ssl': false,
        cafile: 'C:\\project\\ca.pem',
      },
      effective: { loglevel: 'info' },
    }),
    invoke: async (executable, request) => {
      providerRequest = request
      return ok('provider-token')
    },
    resolveExecutable: async value => value,
  })

  await provider.get({ uri: registryOne, permission: 'read-only' })
  t.same(providerRequest.network, {
    httpsProxy: 'https://trusted-proxy.example.test',
    strictSsl: true,
    caFile: 'C:\\trusted\\ca.pem',
  })
})

t.test('local npm-registry-fetch retries with provider credentials', async t => {
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async () => ok('provider-token'),
    resolveExecutable: async value => value,
  })
  let attempts = 0
  const registry = nock(registryOne)
    .get('/package')
    .twice()
    .reply(function () {
      attempts++
      if (attempts === 1) {
        t.equal(this.req.headers.authorization, undefined)
        return [401]
      }
      t.equal(this.req.headers.authorization, 'Bearer provider-token')
      return [200, { ok: true }]
    })
  t.teardown(() => registry.done())

  const response = await npmFetch(`${registryOne}package`, {
    authProvider: provider.authProvider,
    cache: t.testdir(),
    retry: { retries: 0 },
  })
  t.same(await response.json(), { ok: true })
})

t.test('parallel registry requests coalesce initial acquisition and refresh', async t => {
  const count = 20
  const requests = []
  let refreshChallenges = 0
  let releaseRefresh
  const allRefreshChallenges = new Promise(resolve => {
    releaseRefresh = resolve
  })
  const provider = new CredentialProvider({
    config: config({
      user: { [providerKeyOne]: 'provider-one' },
      effective: { loglevel: 'info' },
    }),
    invoke: async (executable, request) => {
      requests.push(request)
      if (request.retry) {
        await allRefreshChallenges
      } else {
        await new Promise(resolve => setImmediate(resolve))
      }
      return ok(`token-${requests.length}`)
    },
    resolveExecutable: async value => value,
  })
  const authProvider = async (error, context) => {
    if (error.statusCode === 401 && context.auth && ++refreshChallenges === count) {
      releaseRefresh()
    }
    Object.assign(authProvider, provider.authProvider)
    return provider.authProvider(error, context)
  }
  const registry = nock(registryOne)
    .persist()
    .get(/\/(initial|refresh)-\d+/)
    .reply(function (uri) {
      const authorization = this.req.headers.authorization
      if (uri.includes('/initial-')) {
        return authorization === 'Bearer token-1' ? [200, { ok: true }] : [401]
      }
      return authorization === 'Bearer token-2' ? [200, { ok: true }] : [401]
    })
  t.teardown(() => nock.cleanAll())
  const fetchOptions = {
    authProvider,
    cache: t.testdir(),
    registry: registryOne,
    retry: { retries: 0 },
  }

  const initial = await Promise.all(Array.from({ length: count }, (_, index) =>
    npmFetch.json(`${registryOne}initial-${index}`, fetchOptions)))
  t.equal(initial.length, count)
  t.equal(requests.length, 1, 'initial challenges share one provider invocation')

  const refreshed = await Promise.all(Array.from({ length: count }, (_, index) =>
    npmFetch.json(`${registryOne}refresh-${index}`, {
      ...fetchOptions,
      forceAuth: { token: 'token-1' },
    })))
  t.equal(refreshed.length, count)
  t.equal(requests.length, 2, 'failed cached credential causes one shared refresh')
  t.equal(requests[1].retry, true)
  t.ok(registry.isDone())
})
