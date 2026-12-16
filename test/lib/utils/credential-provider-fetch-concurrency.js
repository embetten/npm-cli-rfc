const t = require('tap')
const nock = require('nock')
const fetch = require('npm-registry-fetch')
const { CredentialProvider } = require('../../../lib/utils/credential-provider.js')

const registry = 'https://concurrency.example.test/'
const context = { uri: registry, method: 'GET', permission: 'read-only' }
const challenge = { statusCode: 401 }
const deferred = () => {
  let resolve
  const promise = new Promise(done => {
    resolve = done
  })
  return { promise, resolve }
}
const makeProvider = invoke => new CredentialProvider({
  config: {
    get: (name, source) =>
      source === 'user' && name === '//concurrency.example.test/:credentialProvider'
        ? 'provider' : undefined,
  },
  resolveExecutable: async name => name,
  invoke: async (executable, request) => ({
    ok: { v: 1, kind: 'get', auth: { type: 'bearer', token: await invoke(request) } },
  }),
})
const options = provider => ({
  registry, authProvider: provider.authProvider, retry: { retries: 0 }, maxSockets: 128,
})

nock.disableNetConnect()
t.teardown(() => nock.enableNetConnect())

t.test('128 real fetches share acquisition and another 128 reuse the shared cache', async t => {
  const started = deferred()
  const release = deferred()
  t.teardown(release.resolve)
  let calls = 0
  let anonymous = 0
  let authenticated = 0
  const provider = makeProvider(async () => {
    calls++
    started.resolve()
    await release.promise
    return 'initial'
  })
  const server = nock(registry).persist().get(/\/package-\d+/).reply(function () {
    if (!this.req.headers.authorization) {
      anonymous++
      return [401]
    }
    authenticated++
    return this.req.headers.authorization === 'Bearer initial'
      ? [200, { ok: true }] : [401]
  })
  t.teardown(() => nock.cleanAll())
  const batch = () => Promise.all(Array.from({ length: 128 }, (_, i) =>
    fetch.json(`/package-${i}`, options(provider))))
  const initial = batch()
  await started.promise
  t.equal(calls, 1)
  release.resolve()
  t.ok((await initial).every(result => result.ok))
  const before = anonymous
  t.ok((await batch()).every(result => result.ok))
  t.equal(anonymous, before, 'warm batch never takes an anonymous round trip')
  t.equal(authenticated, 256)
  t.equal(calls, 1)
  t.ok(server.isDone())
})

t.test('1,024 fetches across eight registries serialize providers, not HTTP requests', async t => {
  const scopes = Array.from({ length: 8 }, (_, i) => `${registry}feed-${i}/`)
  const user = Object.fromEntries(scopes.map((uri, i) =>
    [`${new URL(uri).href.slice('https:'.length)}:credentialProvider`, `provider-${i}`]))
  const allChallenged = deferred()
  const started = deferred()
  const release = deferred()
  t.teardown(release.resolve)
  t.teardown(() => nock.cleanAll())
  let active = 0
  let maximum = 0
  let anonymous = 0
  const calls = []
  const provider = new CredentialProvider({
    config: { get: (name, source) => source === 'user' ? user[name] : undefined },
    resolveExecutable: async name => name,
    invoke: async (executable, request) => {
      calls.push({ executable, request })
      maximum = Math.max(maximum, ++active)
      started.resolve()
      await release.promise
      await new Promise(resolve => setImmediate(resolve))
      active--
      return {
        ok: { v: 1, kind: 'get', auth: { type: 'bearer', token: request.registry } },
      }
    },
  })
  const waiting = []
  let parallel = 0
  t.teardown(() => {
    for (const callback of waiting.splice(0)) {
      callback(null, [200, { ok: true }])
    }
  })
  const server = nock(registry).persist().get(/\/feed-\d+\/package-\d+/)
    .reply(function (uri, body, callback) {
      if (!this.req.headers.authorization) {
        if (++anonymous === 1024) {
          allChallenged.resolve()
        }
        callback(null, [401])
        return
      }
      const scope = new URL('./', new URL(uri, registry)).href
      if (this.req.headers.authorization !== `Bearer ${scope}`) {
        callback(null, [401])
        return
      }
      waiting.push(callback)
      if (waiting.length === 128) {
        parallel = waiting.length
        for (const respond of waiting.splice(0)) {
          respond(null, [200, { ok: true }])
        }
      }
    })
  const batch = () => Promise.all(scopes.flatMap(uri => Array.from({ length: 128 }, (_, i) =>
    fetch.json(`${uri}package-${i}`, options(provider)))))
  const initial = batch()
  await Promise.all([allChallenged.promise, started.promise])
  t.equal(calls.length, 1, 'other scopes wait while the first provider is held')
  release.resolve()
  t.ok((await initial).every(result => result.ok))
  t.equal(maximum, 1, 'at most one provider invocation is active across all registries')
  t.equal(calls.length, 8, '128 challenges per registry coalesce into one acquisition')
  t.same(calls.map(call => call.executable).sort(), scopes.map((_, i) => `provider-${i}`))
  t.ok(calls.every(call => call.request.retry === false))
  t.equal(parallel, 128, '128 authenticated HTTP requests arrive before any is answered')
  t.ok((await batch()).every(result => result.ok))
  t.equal(calls.length, 8, 'the warm batch never invokes a provider')
  t.equal(anonymous, 1024, 'the warm batch sends cached credentials directly')
  t.ok(server.isDone())
})

t.test('128 concurrent rejected requests share a refresh, including delayed 401s', async t => {
  const release = deferred()
  const allRejected = deferred()
  t.teardown(release.resolve)
  const requests = []
  let rejected = 0
  const provider = makeProvider(async request => {
    requests.push(request)
    if (request.retry) {
      await release.promise
    }
    return request.retry ? 'new' : 'old'
  })
  await provider.get(context)
  nock(registry).persist().get(/\/refresh-\d+/).reply(function () {
    if (this.req.headers.authorization === 'Bearer old') {
      if (++rejected === 128) {
        allRejected.resolve()
      }
      return [401]
    }
    return this.req.headers.authorization === 'Bearer new' ? [200, { ok: true }] : [401]
  })
  t.teardown(() => nock.cleanAll())
  const pending = Promise.all(Array.from({ length: 128 }, (_, i) =>
    fetch.json(`/refresh-${i}`, options(provider))))
  await allRejected.promise
  release.resolve()
  t.ok((await pending).every(result => result.ok))
  t.same(requests.map(request => request.retry), [false, true])
  const late = await Promise.all(Array.from({ length: 128 }, () =>
    provider.authProvider(challenge, { ...context, auth: { token: 'old' } })))
  t.ok(late.every(auth => auth.token === 'new'))
  t.equal(requests.length, 2)
})

t.test('a delayed terminal HTTP 401 cannot discard a newer successful refresh', async t => {
  const lateArrived = deferred()
  const releaseLate = deferred()
  t.teardown(releaseLate.resolve)
  let calls = 0
  const provider = makeProvider(async () => `token-${++calls}`)
  await provider.get(context)
  nock(registry).get('/late').matchHeader('authorization', 'Bearer token-1').reply(401)
  nock(registry).get('/late').matchHeader('authorization', 'Bearer token-2')
    .reply((uri, body, callback) => {
      lateArrived.resolve()
      return releaseLate.promise.then(() => callback(null, [401]))
    })
  nock(registry).get('/advance').matchHeader('authorization', 'Bearer token-2').reply(401)
  nock(registry).get('/advance').matchHeader('authorization', 'Bearer token-3')
    .reply(200, { advanced: true })
  nock(registry).get('/warm').matchHeader('authorization', 'Bearer token-3')
    .reply(200, { warm: true })
  t.teardown(() => nock.cleanAll())
  const late = fetch('/late', options(provider))
  const rejected = t.rejects(late, { statusCode: 401 })
  await lateArrived.promise
  t.same(await fetch.json('/advance', options(provider)), { advanced: true })
  releaseLate.resolve()
  await rejected
  t.same(provider.authProvider.getCached(context), { token: 'token-3' })
  t.same(await fetch.json('/warm', options(provider)), { warm: true })
  t.equal(calls, 3, 'no extra acquisition after the delayed failure')
  t.ok(nock.isDone())
})
