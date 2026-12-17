const t = require('tap')
const { CredentialProvider } = require('../../../lib/utils/credential-provider.js')

const registry = 'https://concurrency.example.test/feed/'
const key = '//concurrency.example.test/feed/:credentialProvider'
const context = { uri: registry, method: 'GET', permission: 'read-only' }
const challenge = { statusCode: 401 }
const ok = token => ({ ok: { v: 1, kind: 'get', auth: { type: 'bearer', token } } })
const deferred = () => {
  let resolve
  const promise = new Promise(done => {
    resolve = done
  })
  return { promise, resolve }
}
const makeProvider = (invoke, user = { [key]: 'provider' }) => new CredentialProvider({
  config: { get: (name, source) => source === 'user' ? user[name] : undefined },
  resolveExecutable: async name => name,
  invoke,
})

t.test('256 initial challenges and subsequent batches share one acquisition', async t => {
  const started = deferred()
  const release = deferred()
  t.teardown(release.resolve)
  let calls = 0
  const provider = makeProvider(async () => {
    calls++
    started.resolve()
    await release.promise
    return ok('initial')
  })
  const pending = Array.from({ length: 256 }, () => provider.authProvider(challenge, context))
  await started.promise
  t.equal(calls, 1, 'one invocation while every caller is waiting')
  release.resolve()
  t.ok((await Promise.all(pending)).every(auth => auth.token === 'initial'))
  for (let batch = 0; batch < 3; batch++) {
    await Promise.all(Array.from({ length: 128 }, () =>
      provider.authProvider(challenge, context)))
  }
  t.equal(calls, 1, 'later anonymous challenges reuse the process cache')
})

t.test('256 rejected cached credentials share one refresh and late challenges reuse it', async t => {
  const started = deferred()
  const release = deferred()
  t.teardown(release.resolve)
  const calls = []
  const provider = makeProvider(async (executable, request) => {
    calls.push(request)
    if (request.retry) {
      started.resolve()
      await release.promise
    }
    return ok(request.retry ? 'refreshed' : 'initial')
  })
  await provider.get(context)
  const rejected = { ...context, auth: { token: 'initial' } }
  const pending = Array.from({ length: 256 }, () =>
    provider.authProvider(challenge, rejected))
  await started.promise
  t.equal(calls.length, 2)
  release.resolve()
  t.ok((await Promise.all(pending)).every(auth => auth.token === 'refreshed'))
  const late = await Promise.all(Array.from({ length: 128 }, () =>
    provider.authProvider(challenge, rejected)))
  t.ok(late.every(auth => auth.token === 'refreshed'))
  t.same(calls.map(request => request.retry), [false, true])
})

t.test('late terminal 401s cannot evict newer credentials', async t => {
  let calls = 0
  const provider = makeProvider(async () => ok(`token-${++calls}`))
  await provider.get(context)
  await provider.authProvider(challenge, { ...context, auth: { token: 'token-1' } })
  for (let i = 0; i < 128; i++) {
    provider.authProvider.invalidate({ ...context, auth: { token: 'token-1' } })
  }
  t.same(provider.authProvider.getCached(context), { token: 'token-2' })
  t.equal(calls, 2)
  provider.authProvider.invalidate({ ...context, auth: { token: 'token-2' } })
  t.equal(provider.authProvider.getCached(context), undefined, 'current rejected auth is evicted')
})

t.test('queued permission refreshes do not evict each other', async t => {
  const calls = []
  const provider = makeProvider(async (executable, request) => {
    calls.push(request)
    return ok(`${request.permission}-${request.retry ? 'new' : 'old'}`)
  })
  const write = { ...context, method: 'PUT', permission: 'read-write' }
  await provider.get(context)
  await provider.get(write)
  const refreshed = await Promise.all([
    provider.authProvider(challenge, { ...context, auth: { token: 'read-only-old' } }),
    provider.authProvider(challenge, { ...write, auth: { token: 'read-write-old' } }),
  ])
  t.same(refreshed, [{ token: 'read-only-new' }, { token: 'read-write-new' }])
  t.same(provider.authProvider.getCached(context), { token: 'read-only-new' })
  t.same(provider.authProvider.getCached(write), { token: 'read-write-new' })
  t.same(calls.map(request => [request.permission, request.retry]), [
    ['read-only', false], ['read-write', false], ['read-only', true], ['read-write', true],
  ])
})

t.test('a current rejection evicts all cached permission variants', async t => {
  const provider = makeProvider(async (executable, request) => ok(request.permission))
  const write = { ...context, method: 'PUT', permission: 'read-write' }
  await provider.get(context)
  await provider.get(write)
  provider.authProvider.invalidate({ ...context, auth: { token: 'read-only' } })
  t.equal(provider.authProvider.getCached(context), undefined)
  t.equal(provider.authProvider.getCached(write), undefined)
})

t.test('Basic credential refreshes coalesce and stale invalidations preserve the new password', async t => {
  let calls = 0
  const provider = makeProvider(async () => ({
    ok: {
      v: 1,
      kind: 'get',
      auth: { type: 'basic', username: 'test-user', password: `password-${++calls}` },
    },
  }))
  const old = await provider.authProvider(challenge, context)
  const refreshed = await Promise.all(Array.from({ length: 128 }, () =>
    provider.authProvider(challenge, { ...context, auth: old })))
  t.equal(calls, 2)
  t.ok(refreshed.every(auth =>
    auth.auth === Buffer.from('test-user:password-2').toString('base64')))
  provider.authProvider.invalidate({ ...context, auth: old })
  t.same(provider.authProvider.getCached(context), refreshed[0])
})

t.test('1,024 requests across eight registry scopes keep one provider process active', async t => {
  const user = {}
  const scopes = Array.from({ length: 8 }, (_, i) =>
    `https://concurrency.example.test/feed-${i}/`)
  for (let i = 0; i < scopes.length; i++) {
    user[`//concurrency.example.test/feed-${i}/:credentialProvider`] = `provider-${i}`
  }
  let active = 0
  let maximum = 0
  let calls = 0
  const provider = makeProvider(async (executable, request) => {
    calls++
    maximum = Math.max(maximum, ++active)
    await new Promise(resolve => setImmediate(resolve))
    active--
    return ok(request.registry)
  }, user)
  const results = await Promise.all(scopes.flatMap(uri => Array.from({ length: 128 }, () =>
    provider.get({ ...context, uri }))))
  t.equal(calls, 8)
  t.equal(maximum, 1)
  t.ok(results.every((result, i) => result.auth.token === scopes[Math.floor(i / 128)]),
    'no cross-scope credential contamination')
})

for (const kind of ['timeout', 'canceled', 'provider-exit']) {
  t.test(`${kind} fans out to waiters without poisoning the queue or caching credentials`, async t => {
    const started = deferred()
    const release = deferred()
    t.teardown(release.resolve)
    const error = Object.assign(new Error(`Synthetic ${kind}`), {
      code: 'ECREDENTIALPROVIDER', kind,
    })
    let calls = 0
    const provider = makeProvider(async () => {
      calls++
      if (calls === 1) {
        started.resolve()
        await release.promise
        throw error
      }
      return ok('recovered')
    })
    const pending = Promise.allSettled(Array.from({ length: 128 }, () => provider.get(context)))
    await started.promise
    release.resolve()
    const results = await pending
    t.equal(calls, 1)
    t.ok(results.every(result => result.status === 'rejected' && result.reason === error))
    t.equal(provider.authProvider.getCached(context), undefined)
    t.same(await provider.get(context), { auth: { type: 'bearer', token: 'recovered' } })
    t.equal(calls, 2, 'a later explicit attempt can recover')
  })
}

t.test('a timeout rejects its caller before cleanup but holds the next invocation', async t => {
  const started = deferred()
  const timeout = deferred()
  const cleanup = deferred()
  t.teardown(() => {
    timeout.resolve()
    cleanup.resolve()
  })

  let calls = 0
  const provider = makeProvider(async (executable, request, ms, signal, spawn, { onTerminate }) => {
    if (++calls === 1) {
      started.resolve()
      await timeout.promise
      onTerminate(cleanup.promise)
      throw Object.assign(new Error('Synthetic timeout'), { kind: 'timeout' })
    }
    return ok('next')
  })
  const first = t.rejects(provider.get(context), { kind: 'timeout' })
  await started.promise
  const next = provider.get({ ...context, permission: 'read-write' })
  timeout.resolve()
  await first
  await new Promise(resolve => setImmediate(resolve))
  t.equal(calls, 1, 'no new provider starts during cleanup')
  cleanup.resolve()
  t.same(await next, { auth: { type: 'bearer', token: 'next' } })
})

t.test('a cached registry does not wait behind another registry provider invocation', async t => {
  const started = deferred()
  const release = deferred()
  t.teardown(release.resolve)
  const provider = makeProvider(async (executable, request) => {
    if (request.registry.includes('/slow/')) {
      started.resolve()
      await release.promise
    }
    return ok(request.registry)
  }, {
    [key]: 'provider',
    '//concurrency.example.test/slow/:credentialProvider': 'slow-provider',
  })
  await provider.get(context)
  const slow = provider.get({ ...context, uri: 'https://concurrency.example.test/slow/' })
  await started.promise
  t.same(await provider.get(context), { auth: { type: 'bearer', token: registry } })
  release.resolve()
  await slow
})

t.test('a failed scope does not strand another scope already waiting in the provider queue', async t => {
  const started = deferred()
  const release = deferred()
  t.teardown(release.resolve)
  const error = Object.assign(new Error('Synthetic provider failure'), {
    code: 'ECREDENTIALPROVIDER', kind: 'provider-exit',
  })
  let calls = 0
  const provider = makeProvider(async (executable, request) => {
    calls++
    if (request.registry === registry) {
      started.resolve()
      await release.promise
      throw error
    }
    return ok('other-scope')
  }, {
    [key]: 'provider',
    '//concurrency.example.test/other/:credentialProvider': 'other-provider',
  })
  const failing = Promise.allSettled(Array.from({ length: 128 }, () => provider.get(context)))
  await started.promise
  const queued = Promise.all(Array.from({ length: 128 }, () =>
    provider.get({ ...context, uri: 'https://concurrency.example.test/other/' })))
  release.resolve()
  t.ok((await failing).every(result => result.status === 'rejected' && result.reason === error))
  t.ok((await queued).every(result => result.auth.token === 'other-scope'))
  t.equal(calls, 2)
})

t.test('separate CLI instances cannot share in-memory credentials', async t => {
  let calls = 0
  const invoke = async () => ok(`process-${++calls}`)
  const first = makeProvider(invoke)
  const second = makeProvider(invoke)
  await Promise.all([first.get(context), second.get(context)])
  t.equal(calls, 2)
  t.notSame(first.authProvider.getCached(context), second.authProvider.getCached(context))
})

for (const shutdown of [false, true]) {
  t.test(`cancellation during fan-out (command shutdown=${shutdown})`, async t => {
    const started = deferred()
    const release = deferred()
    const other = 'https://concurrency.example.test/other/'
    const warm = 'https://concurrency.example.test/warm/'
    const calls = []
    let activeSignal
    t.teardown(release.resolve)
    const provider = makeProvider(async (executable, request, timeout, signal) => {
      calls.push(request.registry)
      if (request.registry === registry) {
        activeSignal = signal
        started.resolve()
        await Promise.race([release.promise, new Promise(resolve =>
          signal.addEventListener('abort', resolve, { once: true }))])
        signal.throwIfAborted()
      }
      return ok(request.registry)
    }, {
      [key]: 'provider',
      '//concurrency.example.test/other/:credentialProvider': 'provider',
      '//concurrency.example.test/warm/:credentialProvider': 'provider',
    })
    await provider.get({ ...context, uri: warm })
    const controller = new AbortController()
    const first = provider.get({ ...context, signal: controller.signal })
    const queued = provider.get({ ...context, uri: other })
    const waiters = Array.from({ length: 128 }, () => provider.get(context))
    const results = Promise.allSettled([first, queued, ...waiters])
    await started.promise
    t.equal(provider.authProvider.getCached({ ...context, uri: warm }).token, warm)
    t.same(calls, [warm, registry])
    if (shutdown) {
      provider.cancel()
      t.ok((await results).every(result =>
        result.status === 'rejected' && result.reason.kind === 'canceled'))
      t.ok(activeSignal.aborted)
      t.same(calls, [warm, registry], 'the queued provider never starts')
      t.equal(provider.authProvider.getCached(context), undefined)
    } else {
      controller.abort()
      await t.rejects(first, { name: 'AbortError' })
      t.notOk(activeSignal.aborted, 'other waiters keep the shared acquisition alive')
      release.resolve()
      const [, next, ...remaining] = await results
      t.equal(next.value.auth.token, other)
      t.ok(remaining.every(result => result.value?.auth.token === registry))
      t.same(calls, [warm, registry, other])
    }
  })
}
