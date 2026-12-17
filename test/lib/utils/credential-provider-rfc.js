const t = require('tap')
const { EventEmitter } = require('node:events')
const { PassThrough } = require('node:stream')
const { join } = require('node:path')
const nock = require('nock')
const fetch = require('npm-registry-fetch')
const {
  CredentialProvider,
  invokeProvider,
  providerEnvironment,
  resolveProviderExecutable,
  validateResponse,
} = require('../../../lib/utils/credential-provider.js')

const registry = 'https://registry.example.test/feed/'
const key = '//registry.example.test/feed/:credentialProvider'
const response = (kind = 'get') => ({
  ok: { v: 1, kind, ...(kind === 'get' ? { auth: { type: 'bearer', token: 'test-token' } } : {}) },
})
const makeConfig = (sources = {}) => ({
  data: new Map(Object.entries(sources).map(([source, data]) => [source, { data }])),
  get: (name, source) => (source ? sources[source] : sources.effective)?.[name],
})
const makeProvider = (options = {}) => new CredentialProvider({
  config: makeConfig({ user: { [key]: 'provider' }, effective: { loglevel: 'info' } }),
  resolveExecutable: async () => process.execPath,
  invoke: async (executable, request) => response(request.kind),
  ...options,
})

t.test('v1 request shapes and non-interactive behavior', async t => {
  const requests = []
  const provider = makeProvider({
    config: makeConfig({
      builtin: { [key]: 'provider', [`${key}AccountHint`]: 'demo-account' },
      effective: { loglevel: 'info', interactive: false },
    }),
    invoke: async (executable, request) => {
      requests.push(request)
      return response(request.kind)
    },
  })
  await provider.get({ uri: registry, permission: 'read-only' })
  await provider.login({ uri: registry })
  await provider.logout({ uri: registry })
  t.same(requests, [
    { versions: [1],
      kind: 'get',
      registry,
      permission: 'read-only',
      interactive: false,
      retry: false,
      logLevel: 'info',
      accountHint: 'demo-account' },
    { versions: [1],
      kind: 'login',
      registry,
      interactive: false,
      retry: true,
      logLevel: 'info',
      accountHint: 'demo-account' },
    { versions: [1], kind: 'logout', registry, logLevel: 'info' },
  ])
})

t.test('untrusted settings warn without overriding trusted executable configuration', async t => {
  const warnings = []
  const listener = (level, title, message) => {
    if (level === 'warn' && title === 'credential-provider') {
      warnings.push(message)
    }
  }
  process.on('log', listener)
  t.teardown(() => process.removeListener('log', listener))
  const provider = makeProvider({
    config: makeConfig({
      user: { [key]: 'trusted-provider' },
      project: { [key]: 'untrusted-project' },
      cli: { [key]: 'untrusted-cli' },
      env: { [key]: 'untrusted-env' },
    }),
    resolveExecutable: async executable => {
      t.equal(executable, 'trusted-provider')
      return process.execPath
    },
  })
  await provider.get({ uri: registry, permission: 'read-only' })
  t.equal(warnings.length, 3)
  t.notMatch(warnings.join('\n'), 'untrusted-project')
})

t.test('insecure transport fails before provider execution', async t => {
  let invoked = 0
  const provider = makeProvider({
    invoke: async () => {
      invoked++
    },
  })
  await t.rejects(provider.get({
    uri: registry.replace('https:', 'http:'), permission: 'read-only',
  }), { kind: 'insecure-registry' })
  t.equal(invoked, 0)
})

t.test('trusted provider takes precedence over a legacy token without falling back', async t => {
  const legacy = {
    '//registry.example.test/feed/:_authToken': 'ignored-token',
    '//other.example.test/:_authToken': 'other-token',
  }
  const config = makeConfig({ user: { [key]: 'provider' }, effective: legacy })
  const provider = makeProvider({ config })
  const opts = { ...legacy, registry, retry: { retries: 0 }, authProvider: provider.authProvider }
  const origin = new URL(registry).origin
  const challenge = nock(origin, { badheaders: ['authorization'] })
    .get('/feed/pkg').reply(401)
  const server = nock(origin)
    .get('/feed/pkg').matchHeader('authorization', 'Bearer test-token').reply(200)
  t.equal((await fetch(`${registry}pkg`, opts)).status, 200)
  t.ok(challenge.isDone())
  t.ok(server.isDone())

  const failing = makeProvider({
    config,
    invoke: async () => ({ err: { kind: 'url-not-supported', message: 'Test provider declined' } }),
  })
  const refused = nock(origin, { badheaders: ['authorization'] })
    .get('/feed/pkg').reply(401)
  await t.rejects(fetch(`${registry}pkg`, { ...opts, authProvider: failing.authProvider }), {
    kind: 'url-not-supported',
  })
  t.ok(refused.isDone())

  const other = nock('https://other.example.test')
    .get('/pkg').matchHeader('authorization', 'Bearer other-token').reply(200)
  t.equal((await fetch('https://other.example.test/pkg', opts)).status, 200)
  t.ok(other.isDone())
})

t.test('provider response metadata cannot change credential scope or permission', async t => {
  const origin = new URL(registry).origin
  const otherScope = `${origin}/other/`
  const requests = []
  const provider = makeProvider({
    invoke: async (executable, request) => {
      requests.push([request.registry, request.permission])
      const { ok } = response()
      return {
        ok: { ...ok, registry: otherScope, scope: otherScope, permission: 'read-write' },
      }
    },
  })
  const opts = { registry, retry: { retries: 0 }, authProvider: provider.authProvider }
  const anonymous = nock(origin, { badheaders: ['authorization'] })
    .get('/feed/pkg').reply(401)
    .get('/other/pkg').reply(200)
    .put('/feed/pkg').reply(200)
  const authenticated = nock(origin)
    .get('/feed/pkg').matchHeader('authorization', 'Bearer test-token').reply(200)
    .get('/feed/next').matchHeader('authorization', 'Bearer test-token').reply(200)

  await fetch(`${registry}pkg`, opts)
  await fetch(`${otherScope}pkg`, opts)
  await fetch(`${registry}pkg`, { ...opts, method: 'PUT', authPermission: 'read-write' })
  await fetch(`${registry}next`, opts)

  t.ok(anonymous.isDone(), 'the claimed scope and write request stay unauthenticated')
  t.ok(authenticated.isDone(), 'the credential is reused only for the original read scope')
  t.same(requests, [[registry, 'read-only']])
})

t.test('invalid provider timeouts fail explicitly', async t => {
  for (const timeout of [-1, 0.5, 'not-a-number', 2 ** 32]) {
    const provider = makeProvider({
      config: makeConfig({ user: { [key]: 'provider', credentialProviderTimeoutMs: timeout } }),
    })
    await t.rejects(provider.get({ uri: registry, permission: 'read-only' }), {
      kind: 'invalid-timeout',
    })
  }
})

t.test('empty or non-string provider settings fail explicitly', async t => {
  for (const executable of ['', false, ['first', 'second']]) {
    const provider = makeProvider({
      config: makeConfig({ user: { [key]: executable } }),
    })
    await t.rejects(provider.get({ uri: registry, permission: 'read-only' }), {
      kind: 'invalid-executable',
    })
  }
})

t.test('403 never invokes or refreshes a provider', async t => {
  let invocations = 0
  const provider = makeProvider({
    invoke: async () => {
      invocations++
      return response()
    },
  })

  t.equal(await provider.authProvider({ statusCode: 403 }, { uri: registry }), undefined)
  t.equal(invocations, 0)
})

t.test('successful trusted publishing disables providers for subsequent registry requests', async t => {
  const sources = { user: { [key]: 'provider' }, effective: {} }
  let invocations = 0
  const provider = makeProvider({
    config: makeConfig(sources),
    invoke: async () => {
      invocations++
      return response()
    },
  })
  await provider.get({ uri: registry, permission: 'read-write' })
  provider.authProvider.useTrustedPublishing({ registry })
  sources.effective['//registry.example.test/feed/:_authToken'] = 'synthetic-exchanged-token'
  t.equal(provider.isConfigured({ uri: `${registry}package` }), false)
  t.equal(provider.getCached({ uri: registry, permission: 'read-write' }), null)
  t.equal(await provider.authProvider({ statusCode: 401 }, { uri: registry }), undefined)
  t.equal(invocations, 1)
})

t.test('response validation rejects malformed envelopes and negotiated versions', t => {
  for (const value of [
    null, [], {},
    { Ok: response().ok },
    { ok: { ...response().ok, v: 2 } },
    { ok: { ...response().ok, kind: 'login' } },
    { ok: { v: 1, kind: 'get' } },
    { ok: { v: 1, kind: 'get', auth: { type: 'unknown' } } },
    { err: { kind: 'other' } },
    { err: { kind: 'unknown', message: 'invalid error kind' } },
    { ok: response().ok, err: { kind: 'other', message: 'ambiguous' } },
  ]) {
    t.throws(() => validateResponse(value), { kind: 'invalid-response' })
  }
  t.throws(() => validateResponse(response(), 'login'), { kind: 'invalid-response' })
  t.throws(() => validateResponse({ ok: { ...response('login').ok, auth: {} } }, 'login'), {
    kind: 'invalid-response',
  })
  t.same(validateResponse(response('logout'), 'logout'), {})
  t.same(validateResponse({
    ok: { v: 1, kind: 'get', auth: { type: 'basic', username: '', password: '' } },
  }), { auth: { type: 'basic', username: '', password: '' } })
  t.end()
})

t.test('unsupported versions include compatibility guidance', async t => {
  const provider = makeProvider({
    invoke: async () => ({
      err: { kind: 'version-not-supported', message: 'Provider supports version 2.' },
    }),
  })
  await t.rejects(provider.get({ uri: registry, permission: 'read-only' }), {
    kind: 'version-not-supported',
    message: /Update npm or the credential provider/,
  })
})

t.test('failed provider logout clears all permission variants for the selected registry only', async t => {
  const actions = []
  const config = makeConfig({
    user: { [key]: 'provider', '//registry.example.test/other/:credentialProvider': 'provider' },
  })
  config.clearCredentialsByURI = (...args) => actions.push(['clear', ...args])
  config.save = async source => actions.push(['save', source])
  const provider = makeProvider({
    config,
    invoke: async (executable, request) => request.kind === 'get' ? response() :
    { err: { kind: 'operation-not-supported', message: 'Unsupported.' } },
  })
  const read = { uri: registry, permission: 'read-only' }
  const write = { uri: registry, permission: 'read-write' }
  const other = { ...read, uri: 'https://registry.example.test/other/' }
  for (const context of [read, write, other]) {
    await provider.get(context)
    t.match(provider.getCached(context), { type: 'bearer' })
  }
  t.equal(await provider.logout({ uri: registry }), true)
  t.equal(provider.getCached(read), null)
  t.equal(provider.getCached(write), null)
  t.match(provider.getCached(other), { type: 'bearer' })
  t.same(actions, [])
  const canceled = makeProvider({
    config,
    invoke: async () => {
      throw Object.assign(new Error('Canceled'), { kind: 'canceled' })
    },
  })
  await t.rejects(canceled.logout({ uri: registry }), { kind: 'canceled' })
  t.same(actions, [])
})

t.test('inherited npm credentials and proxy secrets are filtered case-insensitively', t => {
  t.same(providerEnvironment({
    PATH: 'safe-path',
    OTHER_PROVIDER_SETTING: 'retained',
    npm_config_registry: registry,
    NPM_CONFIG_OTP: 'synthetic',
    npm_config__auth: 'synthetic',
    'NpM_cOnFiG_//registry.example.test/:_AuThToKeN': 'synthetic',
    npm_config__password: 'synthetic',
    npm_config_proxy: 'synthetic',
    npm_config_https_proxy: 'synthetic',
  }), {
    PATH: 'safe-path',
    OTHER_PROVIDER_SETTING: 'retained',
    npm_config_registry: registry,
  })
  t.end()
})

const child = () => {
  const process = new EventEmitter()
  process.stdin = new PassThrough()
  process.stdout = new PassThrough()
  process.kill = () => {
    queueMicrotask(() => process.emit('close', null))
    return true
  }
  return process
}

t.test('provider process validates UTF-8, JSON, output size and exit status', async t => {
  for (const [output, code, kind] of [
    [Buffer.from([0xff]), 0, 'invalid-response'],
    [Buffer.from('{"ok":'), 0, 'invalid-response'],
    [Buffer.alloc(1024 * 1024 + 1), 0, 'invalid-response'],
    [Buffer.from(JSON.stringify(response())), 1, 'provider-exit'],
  ]) {
    const process = child()
    const result = invokeProvider('provider', {}, 1_000, undefined, (exe, args, options) => {
      t.same(args, [])
      t.equal(options.shell, false)
      queueMicrotask(() => {
        process.stdout.end(output)
        process.emit('close', code)
      })
      return process
    })
    await t.rejects(result, { kind })
  }
})

t.test('executable resolution accepts native launchers and rejects relative paths', async t => {
  t.equal(await resolveProviderExecutable(process.execPath), process.execPath)
  await t.rejects(resolveProviderExecutable('.\\provider.exe'), { kind: 'invalid-executable' })
  if (process.platform === 'win32') {
    const dir = t.testdir({ 'provider.cmd': '@echo off\r\n' })
    await t.rejects(resolveProviderExecutable(`${dir}\\provider.cmd`), {
      kind: 'invalid-executable',
    })
  }
})

t.test('executable lookup excludes CWD and relative PATH entries on Windows', {
  skip: process.platform !== 'win32',
}, async t => {
  const dir = t.testdir({
    cwd: { 'provider.exe': '' },
    tools: { 'provider.exe': '' },
  })
  const previousDirectory = process.cwd()
  const previousPath = process.env.PATH
  t.teardown(() => {
    process.chdir(previousDirectory)
    process.env.PATH = previousPath
  })
  process.chdir(join(dir, 'cwd'))
  for (const path of ['', '.', '..\\tools']) {
    process.env.PATH = path
    await t.rejects(resolveProviderExecutable('provider'), { kind: 'invalid-executable' })
  }
  process.env.PATH = `"${join(dir, 'tools')}"`
  t.equal((await resolveProviderExecutable('provider')).toLowerCase(),
    join(dir, 'tools', 'provider.exe').toLowerCase())
})
