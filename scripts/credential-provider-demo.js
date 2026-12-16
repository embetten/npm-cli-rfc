/* eslint-disable no-console -- This standalone demo writes its results directly to the terminal. */
// Demo/test only: this standalone harness uses a synthetic provider and a loopback registry.
const assert = require('node:assert/strict')
const { execFile, execFileSync, spawn } = require('node:child_process')
const { createHash } = require('node:crypto')
const fs = require('node:fs/promises')
const https = require('node:https')
const { tmpdir } = require('node:os')
const { join, resolve: resolvePath } = require('node:path')
const { createRequire } = require('node:module')
const { setTimeout: delay } = require('node:timers/promises')

const providerSource = `
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;
class Provider {
  [DllImport("kernel32.dll")]
  static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);

  static void Main() {
    if (Environment.GetEnvironmentVariable("DEMO_PROVIDER_IGNORE_CTRL_C") == "1" &&
        !SetConsoleCtrlHandler(IntPtr.Zero, true)) {
      throw new System.ComponentModel.Win32Exception();
    }
    Console.OutputEncoding = new UTF8Encoding(false);
    var json = new JavaScriptSerializer();
    var request = json.Deserialize<Dictionary<string, object>>(Console.In.ReadToEnd());
    // An exclusive lock file lets the provider itself detect overlapping invocations.
    var lockPath = Environment.GetEnvironmentVariable("DEMO_PROVIDER_LOCK");
    FileStream held = null;
    var overlapped = false;
    if (!String.IsNullOrEmpty(lockPath)) {
      try {
        held = new FileStream(lockPath, FileMode.CreateNew, FileAccess.Write,
          FileShare.None, 1, FileOptions.DeleteOnClose);
      } catch (IOException) {
        overlapped = true;
      }
    }
    var record = new Dictionary<string, object> {
      { "request", request },
      { "pid", Process.GetCurrentProcess().Id },
      { "overlapped", overlapped },
      { "credentialsFiltered", Environment.GetEnvironmentVariable("npm_config_otp") == null }
    };
    File.AppendAllText(Environment.GetEnvironmentVariable("DEMO_PROVIDER_LOG"),
      json.Serialize(record) + "\\n");
    var delay = Environment.GetEnvironmentVariable("DEMO_PROVIDER_DELAY_MS");
    if (!String.IsNullOrEmpty(delay)) {
      System.Threading.Thread.Sleep(Int32.Parse(delay));
    }
    if (held != null) {
      held.Dispose();
    }
    var kind = (string)request["kind"];
    var mode = Environment.GetEnvironmentVariable("DEMO_PROVIDER_MODE");
    var feed = new Uri((string)request["registry"]).AbsolutePath.Trim('/');
    object accountHint;
    if (mode == "scoped" && (!request.TryGetValue("accountHint", out accountHint) ||
        (string)accountHint != "fixture-" + feed + "-account")) {
      Console.Write(json.Serialize(new { err = new {
        kind = "other", message = "Unexpected fixture account for feed."
      }}));
      return;
    }
    if (mode == "unsupported") {
      Console.Write(json.Serialize(new { err = new {
        kind = "url-not-supported", message = "Synthetic provider declines this registry."
      }}));
      return;
    }
    var ok = new Dictionary<string, object> { { "v", 1 }, { "kind", kind } };
    if (kind == "get") {
      ok["auth"] = mode == "basic"
        ? (object)new { type = "basic", username = "demo", password = "synthetic-password" }
        : new { type = "bearer", token = mode == "scoped"
          ? feed + ((bool)request["retry"] ? "-refreshed" : "")
          : (bool)request["retry"]
          ? "demo-refreshed" : "demo-initial" };
    }
    Console.Write(json.Serialize(new { ok = ok }));
  }
}`

const interruptSource = `
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.IO;

class Interrupt {
  [StructLayout(LayoutKind.Sequential)]
  struct StartupInfo {
    public int Size;
    public IntPtr Reserved, Desktop, Title;
    public int X, Y, XSize, YSize, XCount, YCount, Fill, Flags;
    public short Show, ReservedSize;
    public IntPtr ReservedBytes, Input, Output, Error;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct ProcessInfo {
    public IntPtr Process, Thread;
    public int Pid, Tid;
  }
  [DllImport("kernel32.dll")]
  static extern bool SetHandleInformation(IntPtr handle, int mask, int flags);
  [DllImport("kernel32.dll")]
  static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CreateProcess(string file, StringBuilder command, IntPtr processAttributes,
    IntPtr threadAttributes, bool inherit, int flags, IntPtr environment, string cwd,
    ref StartupInfo startup, out ProcessInfo process);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool FreeConsole();
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool AttachConsole(int pid);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);

  static int Main(string[] args) {
    using (var output = new FileStream(Environment.GetEnvironmentVariable("DEMO_INTERRUPT_OUTPUT"),
        FileMode.Create, FileAccess.Write, FileShare.ReadWrite | FileShare.Inheritable)) {
      return Run(args, output.SafeFileHandle.DangerousGetHandle());
    }
  }

  static int Run(string[] args, IntPtr output) {
    var arguments = Array.ConvertAll(args, arg => "\\"" + arg + "\\"");
    if (!SetHandleInformation(output, 1, 1)) throw new System.ComponentModel.Win32Exception();
    var startup = new StartupInfo {
      Size = Marshal.SizeOf(typeof(StartupInfo)), Flags = 0x100,
      Output = output, Error = output
    };
    ProcessInfo info;
    if (!CreateProcess(args[0], new StringBuilder(String.Join(" ", arguments)), IntPtr.Zero,
        IntPtr.Zero, true, 0x10, IntPtr.Zero, null, ref startup, out info)) {
      throw new System.ComponentModel.Win32Exception();
    }
    CloseHandle(info.Thread);
    using (var npm = Process.GetProcessById(info.Pid)) {
      CloseHandle(info.Process);
      try {
        if (Console.ReadLine() != "interrupt") {
          return 2;
        }
        FreeConsole();
        if (!AttachConsole(info.Pid) || !SetConsoleCtrlHandler(IntPtr.Zero, true) ||
            !GenerateConsoleCtrlEvent(0, 0)) {
          throw new System.ComponentModel.Win32Exception();
        }
        if (!npm.WaitForExit(5000)) {
          Console.Error.WriteLine("npm did not exit within five seconds of Ctrl+C");
          return 2;
        }
        return npm.ExitCode == 0 ? 2 : 130;
      } finally {
        if (!npm.HasExited) npm.Kill();
      }
    }
  }
}`

const run = (file, args, options) => new Promise((resolve, reject) => {
  execFile(file, args, { timeout: 60_000, maxBuffer: 2 * 1024 * 1024, ...options },
    (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') {
        reject(error)
        return
      }
      resolve({ status: error?.code || 0, stdout, stderr })
    })
})

const main = async () => {
  const args = process.argv.slice(2)
  const interruptIndex = args.indexOf('--test-interrupt')
  const testInterrupt = interruptIndex !== -1
  if (testInterrupt) {
    args.splice(interruptIndex, 1)
  }
  let npmRoot = resolvePath(__dirname, '..')
  let tarball
  for (let i = 0; i < args.length; i++) {
    if (!['--npm', '--tarball'].includes(args[i]) || !args[i + 1]) {
      throw new Error('Usage: node credential-provider-demo.js [--npm directory | --tarball file] [--test-interrupt]')
    }
    if (args[i] === '--npm') {
      npmRoot = resolvePath(args[++i])
    } else {
      tarball = resolvePath(args[++i])
    }
  }
  const tar = createRequire(join(npmRoot, 'package.json'))('tar')
  const temp = await fs.mkdtemp(join(tmpdir(), 'npm-credential-provider-demo-'))
  let server
  try {
    if (tarball) {
      const extracted = join(temp, 'extracted')
      await fs.mkdir(extracted)
      await tar.x({ file: tarball, cwd: extracted })
      npmRoot = join(extracted, 'package')
    }
    const requireNpm = createRequire(join(npmRoot, 'package.json'))
    const fetchPath = requireNpm.resolve('npm-registry-fetch')
    assert.ok(fetchPath.startsWith(npmRoot), 'registry-fetch must come from the tested npm')
    const manifest = requireNpm('./package.json')
    assert.equal(manifest.version, '12.2.2', 'demo must use the selected stable npm base')

    const project = join(temp, 'project')
    await fs.mkdir(project)
    await fs.writeFile(join(project, 'package.json'), JSON.stringify({
      name: 'credential-provider-demo', version: '1.0.0', private: true,
    }))
    const cert = join(temp, 'registry-cert.pem')
    const key = join(temp, 'registry-key.pem')
    const openssl = process.env.CREDENTIAL_PROVIDER_DEMO_OPENSSL ||
      (process.platform === 'win32' ? 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe' : 'openssl')
    execFileSync(openssl, [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', key, '-out', cert, '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
    ], { stdio: 'pipe' })

    let executable
    let interruptExecutable
    if (process.platform === 'win32') {
      const source = join(temp, 'Provider.cs')
      executable = join(temp, 'Provider.exe')
      await fs.writeFile(source, providerSource)
      const compiler = join(process.env.WINDIR || 'C:\\Windows',
        'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe')
      execFileSync(compiler, [
        '/nologo', '/target:exe', `/out:${executable}`, '/reference:System.Web.Extensions.dll', source,
      ], { stdio: 'pipe' })
      if (testInterrupt) {
        const interruptFile = join(temp, 'Interrupt.cs')
        interruptExecutable = join(temp, 'Interrupt.exe')
        await fs.writeFile(interruptFile, interruptSource)
        execFileSync(compiler, [
          '/nologo', '/target:exe', `/out:${interruptExecutable}`, interruptFile,
        ], { stdio: 'pipe' })
      }
    } else {
      executable = join(temp, 'provider')
      await fs.writeFile(executable, `#!${process.execPath}
const fs = require('node:fs')
const request = JSON.parse(fs.readFileSync(0, 'utf8'))
const lock = process.env.DEMO_PROVIDER_LOCK
let held = false
if (lock) {
  try {
    fs.closeSync(fs.openSync(lock, 'wx'))
    held = true
  } catch {}
}
fs.appendFileSync(process.env.DEMO_PROVIDER_LOG, JSON.stringify({
  request, pid: process.pid, overlapped: Boolean(lock) && !held,
  credentialsFiltered: process.env.npm_config_otp === undefined,
}) + '\\n')
if (process.env.DEMO_PROVIDER_DELAY_MS) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0,
    Number(process.env.DEMO_PROVIDER_DELAY_MS))
}
if (held) {
  fs.unlinkSync(lock)
}
const scoped = process.env.DEMO_PROVIDER_MODE === 'scoped'
const feed = new URL(request.registry).pathname.split('/')[1]
if (scoped && request.accountHint !== 'fixture-' + feed + '-account') {
  console.log(JSON.stringify({err:{kind:'other',message:'Unexpected fixture account for feed.'}}))
} else if (process.env.DEMO_PROVIDER_MODE === 'unsupported') {
  console.log(JSON.stringify({err:{kind:'url-not-supported',message:'Synthetic decline.'}}))
} else {
  const ok = {v:1,kind:request.kind}
  if (request.kind === 'get') {
    ok.auth = process.env.DEMO_PROVIDER_MODE === 'basic'
      ? {type:'basic',username:'demo',password:'synthetic-password'}
      : {type:'bearer',token:scoped
        ? feed + (request.retry ? '-refreshed' : '')
        : request.retry ? 'demo-refreshed' : 'demo-initial'}
  }
  console.log(JSON.stringify({ok}))
}
`)
      await fs.chmod(executable, 0o700)
    }

    const packageDir = join(temp, 'package-source')
    await fs.mkdir(join(packageDir, 'package'), { recursive: true })
    await fs.writeFile(join(packageDir, 'package', 'package.json'), JSON.stringify({
      name: 'demo-rfc-package', version: '1.0.0',
    }))
    const chunks = []
    for await (const chunk of tar.c({ cwd: packageDir, gzip: true }, ['package'])) {
      chunks.push(chunk)
    }
    const packages = new Map([['demo-rfc-package', Buffer.concat(chunks)]])
    const widePackages = Array.from({ length: 32 }, (_, i) => `wide-rfc-package-${i}`)
    for (const name of widePackages) {
      await fs.writeFile(join(packageDir, 'package', 'package.json'), JSON.stringify({
        name, version: '1.0.0',
      }))
      const bytes = []
      for await (const chunk of tar.c({ cwd: packageDir, gzip: true }, ['package'])) {
        bytes.push(chunk)
      }
      packages.set(name, Buffer.concat(bytes))
    }
    const tool = { name: '@demo-tools/tool',
      version: '1.0.0',
      bin: { 'demo-tool': 'cli.js' },
      dependencies: { '@demo-deps/dep': '1.0.0' } }
    const dependency = { name: '@demo-deps/dep', version: '1.0.0' }
    await fs.writeFile(join(packageDir, 'package', 'cli.js'),
      '#!/usr/bin/env node\nconsole.log(require("@demo-deps/dep/package.json").version)\n')
    const scopedRoutes = new Map()
    for (const [pkg, feed, tarballPath] of [
      [tool, 'tools', '/tools/tool.tgz'],
      [dependency, 'deps', '/assets/dep.tgz'],
    ]) {
      await fs.writeFile(join(packageDir, 'package', 'package.json'), JSON.stringify(pkg))
      const bytes = []
      for await (const chunk of tar.c({
        cwd: packageDir, gzip: true,
      }, ['package/package.json', ...(pkg.bin ? ['package/cli.js'] : [])])) {
        bytes.push(chunk)
      }
      scopedRoutes.set(`/${feed}/${pkg.name}`, { feed, pkg, tarballPath })
      scopedRoutes.set(tarballPath, { feed: pkg.bin ? feed : 'anonymous', bytes: Buffer.concat(bytes) })
    }
    const requests = []
    const uploads = []
    const pendingTarballs = []
    const pendingParallel = []
    let parallelRequests = 0
    let proveParallelTarballs = false
    let parallelTarballs = 0
    const certificate = await fs.readFile(cert)
    server = https.createServer({
      cert: certificate,
      key: await fs.readFile(key),
      ca: certificate,
      requestCert: true,
      rejectUnauthorized: false,
    }, (request, response) => {
      const auth = request.headers.authorization
      if (request.url === '/mtls-package') {
        const status = !request.socket.authorized ? 403 : !auth ? 401
          : auth === 'Bearer demo-initial' ? 200 : 403
        response.writeHead(status, { 'content-type': 'application/json' })
          .end(JSON.stringify(status === 200 ? { versions: { '1.0.0': {} } } : {}))
        return
      }
      if (request.method === 'PUT' || request.method === 'POST') {
        const path = request.url
        if (request.method === 'POST' && path === '/-/npm/v1/oidc/token/exchange/package/demo-write') {
          request.resume()
          const accepted = auth === 'Bearer fixture-identity'
          response.writeHead(accepted ? 200 : 403, { 'content-type': 'application/json' })
            .end(JSON.stringify(accepted ? { token: 'fixture-exchanged' } : {}))
          return
        }
        if ((request.method === 'PUT' && path === '/demo-write') ||
            (request.method === 'POST' && path === '/-/stage/package/demo-write')) {
          const body = []
          request.on('data', chunk => body.push(chunk))
          request.on('end', () => {
            uploads.push({ path, auth, body: Buffer.concat(body) })
            const status = !auth ? 401
              : ['Bearer demo-initial', 'Bearer fixture-exchanged'].includes(auth) ? 201 : 403
            response.writeHead(status, { 'content-type': 'application/json' })
              .end(JSON.stringify(status === 201 ? { stageId: 'fixture-stage' } : {}))
          })
          return
        }
        if (path !== '/-/npm/v1/security/advisories/bulk' || request.method !== 'POST') {
          request.resume()
          response.writeHead(405).end()
          return
        }
      }
      const state = auth === 'Bearer demo-initial' ? 'initial'
        : auth === 'Bearer demo-refreshed' ? 'refreshed'
        : auth === 'Bearer tools' ? 'tools'
        : auth === 'Bearer deps' ? 'deps'
        : auth === 'Bearer deps-refreshed' ? 'deps-refreshed'
        : auth === `Basic ${Buffer.from('demo:synthetic-password').toString('base64')}` ? 'basic'
        : auth ? 'other' : 'anonymous'
      requests.push({ path: request.url, state, method: request.method })
      const name = request.url.slice(1).split(/[/?]/)[0]
      const parallel = /^\/parallel-\d+\/(cold|warm|refresh|warm-refresh|legacy)\/package-\d+$/
        .exec(request.url)
      const scoped = scopedRoutes.get(request.url.replace(/%2f/ig, '/'))
      if (scoped) {
        if (state !== scoped.feed) {
          const rejected = state === 'anonymous' || `${state}-refreshed` === scoped.feed
          response.writeHead(rejected ? 401 : 403).end()
        } else if (scoped.redirect) {
          response.writeHead(302, { location: scoped.redirect }).end()
        } else if (scoped.bytes) {
          response.writeHead(200, { 'content-type': 'application/octet-stream' }).end(scoped.bytes)
        } else {
          const { pkg, tarballPath } = scoped
          response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
            name: pkg.name,
            'dist-tags': { latest: pkg.version },
            versions: {
              [pkg.version]: { ...pkg, dist: { tarball: new URL(tarballPath, registry).href } },
            },
          }))
        }
      } else if (parallel) {
        const expected = ['refresh', 'warm-refresh', 'legacy'].includes(parallel[1])
          ? 'refreshed' : 'initial'
        if (state !== expected) {
          response.writeHead(401).end()
          return
        }
        pendingParallel.push(() => response.writeHead(200, {
          'content-type': 'application/json',
        }).end(JSON.stringify({ path: request.url })))
        if (pendingParallel.length === 128) {
          parallelRequests = pendingParallel.length
          for (const send of pendingParallel.splice(0)) {
            send()
          }
        }
      } else if (request.url === '/forbidden-rfc-package') {
        response.writeHead(403).end()
      } else if (state === 'anonymous' ||
        (request.url === '/refresh-rfc-package' && state !== 'refreshed')) {
        response.writeHead(401).end()
      } else if (request.url === '/-/npm/v1/security/advisories/bulk') {
        request.resume()
        response.writeHead(200, { 'content-type': 'application/json' }).end('{}')
      } else if (request.url.endsWith('.tgz')) {
        const bytes = packages.get(name)
        if (!bytes) {
          response.writeHead(404).end()
          return
        }
        const send = () => response.writeHead(200, {
          'content-type': 'application/octet-stream',
        }).end(bytes)
        if (proveParallelTarballs && widePackages.includes(name)) {
          pendingTarballs.push(send)
          if (pendingTarballs.length === 2) {
            parallelTarballs = pendingTarballs.length
            proveParallelTarballs = false
            for (const respond of pendingTarballs.splice(0)) {
              respond()
            }
          }
        } else {
          send()
        }
      } else if (request.url === '/-/whoami') {
        response.writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ username: 'demo-user' }))
      } else {
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
          name,
          'dist-tags': { latest: '1.0.0' },
          versions: {
            '1.0.0': {
              name,
              version: '1.0.0',
              dist: { tarball: `${registry}${name}/-/${name}-1.0.0.tgz` },
            },
          },
        }))
      }
    })
    await new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', resolve)
    })
    const registry = `https://127.0.0.1:${server.address().port}/`
    const userconfig = join(temp, 'user.npmrc')
    const globalconfig = join(temp, 'global.npmrc')
    const log = join(temp, 'provider.jsonl')
    const configKey = `//127.0.0.1:${server.address().port}/`
    const configuration = [
      `registry=${registry}`,
      `${configKey}:credentialProvider=${executable}`,
      `cafile=${cert}`,
      'update-notifier=false',
    ].join('\n') + '\n'
    await fs.writeFile(userconfig, configuration)
    await fs.writeFile(globalconfig, '')
    const env = Object.fromEntries([
      'PATH', 'Path', 'SystemRoot', 'WINDIR', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP',
    ].filter(name => process.env[name] !== undefined).map(name => [name, process.env[name]]))
    Object.assign(env, {
      HOME: temp,
      USERPROFILE: temp,
      APPDATA: temp,
      LOCALAPPDATA: temp,
      NO_PROXY: '127.0.0.1,localhost',
      NO_COLOR: '1',
      DEMO_PROVIDER_LOG: log,
      npm_config_otp: '123456',
    })
    const invoke = async (command, {
      mode = '', expect = 0, extraEnv = {}, cwd = project, cache = join(temp, 'cache'), npx = false,
    } = {}) => {
      await fs.writeFile(log, '')
      const result = await run(process.execPath, [
        join(npmRoot, 'bin', npx ? 'npx-cli.js' : 'npm-cli.js'),
        '--userconfig', userconfig, '--globalconfig', globalconfig,
        '--cache', cache, '--no-interactive', '--no-audit', '--no-fund',
        ...command,
      ], { cwd, env: { ...env, ...extraEnv, DEMO_PROVIDER_MODE: mode } })
      assert.equal(result.status, expect, result.stderr)
      const calls = (await fs.readFile(log, 'utf8')).trim().split('\n')
        .filter(Boolean).map(line => JSON.parse(line))
      for (const call of calls) {
        assert.deepEqual(call.request.versions, [1])
        assert.equal(call.credentialsFiltered, true)
        if (call.request.kind !== 'logout') {
          assert.equal(call.request.interactive, false)
        }
      }
      return { ...result, calls }
    }
    const view = await invoke(['view', 'demo-rfc-package', 'version', '--json'])
    assert.deepEqual(JSON.parse(view.stdout), ['1.0.0'])
    assert.equal(view.calls.length, 1)
    assert.equal(view.calls[0].request.retry, false)
    console.log('PASS: anonymous 401 -> v1 provider -> authenticated view')

    const identity = await invoke(['whoami'])
    assert.equal(identity.stdout.trim(), 'demo-user')
    assert.equal(identity.calls.length, 1)
    console.log('PASS: whoami uses provider authentication without legacy credentials')

    const installed = await invoke([
      'install', 'demo-rfc-package', '--ignore-scripts', '--no-save', '--package-lock=false',
    ])
    assert.equal(installed.calls.length, 1)
    assert.equal(JSON.parse(await fs.readFile(
      join(project, 'node_modules', 'demo-rfc-package', 'package.json'), 'utf8')).version, '1.0.0')
    console.log('PASS: install uses cached provider authentication for the package tarball')

    const scopedConfig = [
      `registry=${registry}`,
      `@demo-tools:registry=${registry}tools/`,
      `@demo-deps:registry=${registry}deps/`,
      `${configKey}tools/:credentialProvider=${executable}`,
      `${configKey}tools/:credentialProviderAccountHint=fixture-tools-account`,
      `${configKey}deps/:credentialProvider=${executable}`,
      `${configKey}deps/:credentialProviderAccountHint=fixture-deps-account`,
      `cafile=${cert}`,
      'update-notifier=false',
    ].join('\n') + '\n'
    const beforeExec = requests.length
    await fs.writeFile(userconfig, scopedConfig)
    const exec = await invoke([
      '--yes', '--ignore-scripts', '--allow-remote=all', '--loglevel=info', '@demo-tools/tool@1.0.0',
    ], {
      npx: true,
      mode: 'scoped',
      cache: join(temp, 'scoped-cache'),
      extraEnv: { DEMO_PROVIDER_DELAY_MS: '50', DEMO_PROVIDER_LOCK: join(temp, 'provider.lock') },
    })
    assert.equal(exec.stdout.trim(), '1.0.0')
    assert.deepEqual(exec.calls.map(({ request }) => request.registry).sort(),
      [`${registry}deps/`, `${registry}tools/`])
    assert.ok(exec.calls.every(({ request, overlapped }) =>
      request.kind === 'get' && request.permission === 'read-only' && !request.retry && !overlapped))
    for (const feed of ['tools', 'deps']) {
      const feedURL = `${registry}${feed}/`
      const call = exec.calls.find(({ request }) => request.registry === feedURL)
      assert.equal(call.request.accountHint, `fixture-${feed}-account`)
      assert.ok(exec.stderr.includes(`acquiring read-only credentials for ${feedURL}`))
    }
    assert.doesNotMatch(exec.stderr, /fixture-(tools|deps)-account|Bearer (tools|deps)/)
    const scopedRequests = requests.slice(beforeExec)
    for (const [path, { feed }] of scopedRoutes) {
      const states = scopedRequests.filter(request => request.path.replace(/%2f/ig, '/') === path)
        .map(request => request.state)
      assert.ok(states.includes(feed), `${path} must receive ${feed} auth state`)
      assert.ok(states.every(state => state === feed || state === 'anonymous'),
        `${path} must not receive unrelated credentials`)
    }
    const beforeMismatch = requests.length
    await fs.writeFile(userconfig, scopedConfig.replace('fixture-tools-account', 'fixture-deps-account'))
    const mismatch = await invoke(['view', '@demo-tools/tool', 'version'], { mode: 'scoped', expect: 1 })
    assert.match(mismatch.stderr, /ECREDENTIALPROVIDER/)
    assert.match(mismatch.stderr, /Unexpected fixture account for feed/)
    assert.deepEqual(mismatch.calls.map(({ request }) => [request.registry, request.accountHint]),
      [[`${registry}tools/`, 'fixture-deps-account']])
    assert.deepEqual(requests.slice(beforeMismatch).map(({ state }) => state), ['anonymous'])
    await fs.writeFile(userconfig, configuration)
    console.log('PASS: npx uses one provider for two feed/account mappings; mismatched accounts are refused')

    const verifyInterrupt = async () => {
      await fs.writeFile(userconfig, scopedConfig)
      await fs.writeFile(log, '')
      const interruptLog = join(temp, 'interrupt.log')
      await fs.writeFile(interruptLog, '')
      const interruptArgs = [
        join(npmRoot, 'bin', 'npx-cli.js'),
        '--userconfig', userconfig, '--globalconfig', globalconfig,
        '--cache', join(temp, 'interrupt-cache'), '--no-interactive', '--no-audit',
        '--yes', '--ignore-scripts', '--loglevel=silly',
        '--package=@demo-tools/tool@1.0.0', '--package=@demo-deps/dep@1.0.0', '--', 'demo-tool',
      ]
      const interrupt = spawn(interruptExecutable || process.execPath,
        interruptExecutable ? [process.execPath, ...interruptArgs] : interruptArgs, {
          cwd: project,
          env: { ...env,
            DEMO_PROVIDER_MODE: 'scoped',
            DEMO_PROVIDER_DELAY_MS: '120000',
            ...(interruptExecutable ? {
              DEMO_PROVIDER_IGNORE_CTRL_C: '1', DEMO_INTERRUPT_OUTPUT: interruptLog,
            } : {}) },
          stdio: [interruptExecutable ? 'pipe' : 'ignore', 'ignore', 'pipe'],
        })
      let interruptOutput = ''
      let launcherOutput = ''
      interrupt.stderr.setEncoding('utf8').on('data', chunk => {
        launcherOutput += chunk
      })
      const exited = new Promise(resolve => {
        interrupt.once('error', error => resolve({ error }))
        interrupt.once('close', (code, signal) => resolve({ code, signal }))
      })
      const readCalls = async () => (await fs.readFile(log, 'utf8')).trim().split('\n')
        .filter(Boolean).map(line => JSON.parse(line))
      const waitFor = async (check, message, timeout = 30_000) => {
        const deadline = Date.now() + timeout
        do {
          const value = await check()
          if (value) {
            return value
          }
          await delay(25)
        } while (Date.now() < deadline)
        assert.fail(typeof message === 'function' ? message() : message)
      }
      const stopped = pid => {
        try {
          process.kill(pid, 0)
        } catch (error) {
          if (error.code !== 'ESRCH') {
            throw error
          }
          return true
        }
        return false
      }
      try {
        const active = await waitFor(async () => {
          if (interruptExecutable) {
            interruptOutput = await fs.readFile(interruptLog, 'utf8')
          } else {
            interruptOutput = launcherOutput
          }
          assert.equal(interrupt.exitCode, null, interruptOutput)
          const [call] = await readCalls()
          return ['tools', 'deps'].every(feed =>
            interruptOutput.includes(`queued read-only credentials for ${registry}${feed}/`)) && call
        }, () => `npm did not queue both feeds: ${interruptOutput}`)
        assert.equal(stopped(active.pid), false, 'the provider must be alive before interrupting npm')
        if (interruptExecutable) {
          interrupt.stdin.end('interrupt\n')
        } else {
          assert.ok(interrupt.kill('SIGINT'))
        }
        const outcome = await waitFor(() => Promise.race([exited, Promise.resolve()]),
          'npm did not exit after interrupt', 8000)
        assert.ifError(outcome.error)
        assert.ok(interruptExecutable ? outcome.code === 130 : outcome.signal === 'SIGINT',
          `Unexpected interrupt result ${JSON.stringify(outcome)}:\n${launcherOutput}\n${interruptOutput}`)
        await waitFor(() => stopped(active.pid), 'the active provider survived the interrupt', 5000)
        assert.equal((await readCalls()).length, 1, 'the queued provider must not start')
      } finally {
        if (interruptExecutable) {
          interrupt.stdin.end()
        } else if (interrupt.exitCode === null && interrupt.signalCode === null) {
          interrupt.kill('SIGKILL')
        }
        for (const { pid } of await readCalls()) {
          if (!stopped(pid)) {
            process.kill(pid, 'SIGKILL')
          }
        }
        await exited
      }
      console.log('PASS: interrupting npm stops the active provider and skips the queued feed')
    }
    if (testInterrupt) {
      await verifyInterrupt()
    }

    const publicTarball = '/assets/dep.tgz'
    const privateTarball = '/deps/locked-dep.tgz'
    const publicRedirect = '/tools/locked-public.tgz'
    const privateRedirect = '/tools/locked-private.tgz'
    const { bytes: lockedBytes } = scopedRoutes.get(publicTarball)
    scopedRoutes.set(privateTarball, { feed: 'deps-refreshed', bytes: lockedBytes })
    scopedRoutes.set(publicRedirect, { feed: 'tools', redirect: publicTarball })
    scopedRoutes.set(privateRedirect, { feed: 'tools', redirect: privateTarball })
    const integrity = `sha512-${createHash('sha512').update(lockedBytes).digest('base64')}`
    await fs.writeFile(userconfig, scopedConfig)
    for (const [name, resolved, feeds, hops] of [
      ['direct', publicTarball, [], [[publicTarball, 'anonymous']]],
      ['public-redirect', publicRedirect, ['tools'], [
        [publicRedirect, 'anonymous'], [publicRedirect, 'tools'], [publicTarball, 'anonymous'],
      ]],
      ['private-redirect', privateRedirect, ['tools', 'deps', 'deps'], [
        [privateRedirect, 'anonymous'], [privateRedirect, 'tools'],
        [privateTarball, 'anonymous'], [privateTarball, 'deps'], [privateTarball, 'deps-refreshed'],
      ]],
    ]) {
      const cwd = join(temp, `locked-${name}`)
      await fs.mkdir(cwd)
      const root = {
        name: `locked-${name}`,
        version: '1.0.0',
        dependencies: { [dependency.name]: dependency.version },
      }
      await fs.writeFile(join(cwd, 'package.json'), JSON.stringify(root))
      const entry = `node_modules/${dependency.name}`
      const lockfile = JSON.stringify({
        name: root.name,
        version: root.version,
        lockfileVersion: 3,
        packages: {
          '': root,
          [entry]: {
            version: dependency.version,
            resolved: new URL(resolved, registry).href,
            integrity,
          },
        },
      })
      const lockPath = join(cwd, 'package-lock.json')
      await fs.writeFile(lockPath, lockfile)
      const before = requests.length
      const result = await invoke(['ci', '--ignore-scripts', '--allow-remote=all'], {
        cwd, mode: 'scoped', cache: join(cwd, 'cache'),
      })
      assert.deepEqual(result.calls.map(({ request }) =>
        [request.registry, request.kind, request.permission, request.retry]),
      feeds.map((feed, i) => [new URL(`${feed}/`, registry).href, 'get', 'read-only',
        feeds.indexOf(feed) !== i]))
      assert.deepEqual(requests.slice(before).map(({ path, state }) => [path, state]), hops)
      assert.deepEqual(JSON.parse(await fs.readFile(join(cwd, entry, 'package.json'), 'utf8')), dependency)
      assert.equal(await fs.readFile(lockPath, 'utf8'), lockfile)
    }
    await fs.writeFile(userconfig, configuration)
    console.log('PASS: npm ci follows locked tarball URLs and authenticates each redirect destination separately')

    for (let attempt = 0; attempt < 3; attempt++) {
      const audit = attempt === 2
      const cwd = join(temp, `wide-project-${attempt}`)
      await fs.mkdir(cwd)
      await fs.writeFile(join(cwd, 'package.json'), JSON.stringify({
        name: `wide-install-${attempt}`,
        version: '1.0.0',
        private: true,
        dependencies: Object.fromEntries(widePackages.map(name => [name, '1.0.0'])),
      }))
      const before = requests.length
      proveParallelTarballs = true
      parallelTarballs = 0
      const batch = await invoke([
        'install', '--ignore-scripts', audit ? '--audit' : '--package-lock=false',
      ], {
        cwd,
        cache: join(temp, `wide-cache-${attempt}`),
        extraEnv: { DEMO_PROVIDER_DELAY_MS: '200' },
      })
      assert.equal(batch.calls.length, 1)
      assert.deepEqual(batch.calls.map(call => call.request.permission).sort(),
        ['read-only'])
      assert.ok(batch.calls.every(call => call.request.retry === false))
      assert.equal(parallelTarballs, 2, 'two tarballs must arrive before either is answered')
      const tarballs = requests.slice(before).filter(request => request.path.endsWith('.tgz'))
      assert.equal(tarballs.length, widePackages.length)
      assert.ok(tarballs.every(request => request.state === 'initial'))
      if (audit) {
        assert.ok(requests.slice(before).some(request =>
          request.path === '/-/npm/v1/security/advisories/bulk' &&
          request.method === 'POST' && request.state === 'initial'))
      }
      for (const name of widePackages) {
        const installedManifest = JSON.parse(await fs.readFile(
          join(cwd, 'node_modules', name, 'package.json'), 'utf8'))
        assert.equal(installedManifest.name, name)
        assert.equal(installedManifest.version, '1.0.0')
      }
    }
    console.log('PASS: three consecutive 32-package installs keep tarballs parallel and acquire once per permission')
    console.log('PASS: audited install reuses read-only credentials for npm audit POST requests')

    await fs.writeFile(log, '')
    const parallel = await run(process.execPath, ['-e', `
const assert = require('node:assert/strict')
const fs = require('node:fs/promises')
const { join } = require('node:path')
const { createRequire } = require('node:module')
const [root, registry, executable, cert] = process.argv.slice(1)
const requireNpm = createRequire(join(root, 'package.json'))
const fetch = requireNpm('npm-registry-fetch')
const { CredentialProvider, invokeProvider } = requireNpm('./lib/utils/credential-provider.js')
const main = async () => {
  const scopes = Array.from({ length: 8 }, (_, i) => new URL('parallel-' + i + '/', registry).href)
  const user = Object.fromEntries(scopes.map(uri =>
    [uri.slice('https:'.length) + ':credentialProvider', executable]))
  const legacyTokens = Object.fromEntries(scopes.map(uri =>
    [uri.slice('https:'.length) + ':_authToken', 'demo-refreshed']))
  const calls = []
  const timings = []
  let providerMs = 0
  let active = 0
  let maximum = 0
  const provider = new CredentialProvider({
    config: {
      get: (name, source) => source === 'user' ? user[name]
        : name === 'interactive' ? false : name === 'loglevel' ? 'silent' : undefined,
    },
    invoke: async (...args) => {
      maximum = Math.max(maximum, ++active)
      calls.push(args[1])
      const start = performance.now()
      try {
        return await invokeProvider(...args)
      } finally {
        providerMs += performance.now() - start
        active--
      }
    },
  })
  const opts = {
    registry, ca: await fs.readFile(cert),
    retry: { retries: 0 }, maxSockets: 128,
  }
  const providerOpts = { ...opts, authProvider: provider.authProvider }
  const legacyOpts = { ...opts, ...legacyTokens }
  for (const [round, expectedCalls] of [
    ['cold', 8], ['warm', 8], ['refresh', 16], ['warm-refresh', 16], ['legacy', 16],
  ]) {
    const urls = scopes.flatMap(uri => Array.from({ length: 128 }, (_, i) =>
      new URL(round + '/package-' + i, uri)))
    const latencies = []
    const callsBefore = calls.length
    const providerMsBefore = providerMs
    const roundOpts = round === 'legacy' ? legacyOpts : providerOpts
    const start = performance.now()
    const results = await Promise.all(urls.map(async url => {
      const requestStart = performance.now()
      const result = await fetch.json(url.href, roundOpts)
      latencies.push(performance.now() - requestStart)
      return result
    }))
    const elapsedMs = performance.now() - start
    latencies.sort((a, b) => a - b)
    timings.push({
      round,
      elapsedMs: Math.round(elapsedMs),
      fetchesPerSecond: Math.round(urls.length * 1000 / elapsedMs),
      p95Ms: Math.round(latencies[Math.ceil(latencies.length * 0.95) - 1]),
      providerCalls: calls.length - callsBefore,
      providerMs: Math.round(providerMs - providerMsBefore),
    })
    assert.deepEqual(results.map(result => result.path), urls.map(url => url.pathname))
    assert.equal(calls.length, expectedCalls, round + ': one provider call per cold/rejected scope')
  }
  for (const scope of scopes) {
    assert.deepEqual(calls.filter(call => call.registry === scope).map(call => call.retry),
      [false, true], 'one acquisition and one refresh per scope')
  }
  assert.equal(maximum, 1, 'real provider processes never overlap')
  assert.equal(active, 0)
  console.log(JSON.stringify({ providerCalls: calls.length, maximum, timings }))
}
main().catch(error => { console.error(error); process.exitCode = 1 })
`, npmRoot, registry, executable, cert], {
      cwd: project,
      env: { ...env, DEMO_PROVIDER_DELAY_MS: '50', DEMO_PROVIDER_LOCK: join(temp, 'provider.lock') },
    })
    assert.equal(parallel.status, 0, parallel.stderr)
    const { timings, ...evidence } = JSON.parse(parallel.stdout)
    assert.deepEqual(evidence, {
      providerCalls: 16, maximum: 1,
    })
    const processes = (await fs.readFile(log, 'utf8')).trim().split('\n').map(line => JSON.parse(line))
    assert.equal(processes.length, 16, 'sixteen provider processes were spawned')
    assert.ok(processes.every(record => record.overlapped === false),
      'no provider process observed another provider holding its lock')
    assert.equal(processes.filter(record => record.request.retry === false).length, 8)
    assert.equal(processes.filter(record => record.request.retry === true).length, 8)
    assert.equal(parallelRequests, 128,
      '128 authenticated HTTPS requests must arrive before any is answered')
    assert.equal(pendingParallel.length, 0)
    for (const round of ['cold', 'warm', 'refresh', 'warm-refresh', 'legacy']) {
      const matching = requests.filter(request =>
        new RegExp(`^/parallel-\\d+/${round}/`).test(request.path))
      assert.equal(matching.length, ['cold', 'refresh'].includes(round) ? 2048 : 1024)
      assert.equal(matching.filter(request => request.state === 'anonymous').length,
        round === 'cold' ? 1024 : 0)
    }
    console.log('PASS: 4,096 fetches across eight registry scopes keep 128 HTTPS requests parallel')
    console.log('PASS: 1,024 legacy-token fetches authenticate on the first request without a provider')
    console.log('PASS: 16 real provider processes run sequentially: eight acquisitions and eight refreshes')
    console.log(`EVIDENCE: ${JSON.stringify({
      fetches: 4096,
      maxParallelHttpsHeld: parallelRequests,
      providerProcesses: processes.length,
      overlappingProviderProcesses: processes.filter(record => record.overlapped).length,
      maxActiveProviderInvocations: evidence.maximum,
    })}`)
    console.log(`PERFORMANCE: ${JSON.stringify(timings)}`)

    const refresh = await invoke(['view', 'refresh-rfc-package', 'version', '--json'])
    assert.deepEqual(refresh.calls.map(call => call.request.retry), [false, true])
    console.log('PASS: rejected credentials refresh once without replaying the command')

    const forbidden = await invoke(['view', 'forbidden-rfc-package', 'version'], { expect: 1 })
    assert.equal(forbidden.calls.length, 0)
    console.log('PASS: 403 does not invoke a provider')

    const basic = await invoke(['view', 'demo-rfc-package', 'version'], { mode: 'basic' })
    assert.equal(basic.calls.length, 1)
    assert.ok(requests.some(request => request.state === 'basic'))
    console.log('PASS: Basic authentication uses the v1 response')

    const login = await invoke(['login'])
    assert.equal(login.calls[0].request.kind, 'login')
    assert.equal(login.calls[0].request.retry, true)
    assert.equal(login.calls[0].request.permission, undefined)
    const logout = await invoke(['logout'])
    assert.equal(logout.calls[0].request.kind, 'logout')
    assert.equal(logout.calls[0].request.retry, undefined)
    assert.equal(await fs.readFile(userconfig, 'utf8'), configuration)
    console.log('PASS: login/logout delegate without persisting returned credentials')

    const unsupported = await invoke(['view', 'demo-rfc-package', 'version'], {
      mode: 'unsupported', expect: 1,
    })
    assert.match(unsupported.stderr, /ECREDENTIALPROVIDER/)
    assert.equal(unsupported.calls.length, 1)
    console.log('PASS: unsupported provider errors never fall back')

    await fs.writeFile(join(project, '.npmrc'), `${configKey}:credentialProvider=untrusted-project\n`)
    const untrusted = await invoke([
      `--${configKey}:credentialProvider=untrusted-cli`,
      'view', 'demo-rfc-package', 'version',
    ], { extraEnv: { [`npm_config_${configKey}:credentialProvider`]: 'untrusted-env' } })
    assert.equal(untrusted.calls.length, 1)
    for (const source of ['project', 'cli', 'env']) {
      assert.match(untrusted.stderr, new RegExp(`untrusted ${source} configuration`))
    }
    await fs.unlink(join(project, '.npmrc'))
    console.log('PASS: project, CLI and environment settings cannot override provider trust')

    const tokenConfiguration = configuration + `${configKey}:_authToken=synthetic-legacy\n`
    await fs.writeFile(userconfig, tokenConfiguration)
    const before = requests.length
    const preferred = await invoke(['view', 'demo-rfc-package', 'version'])
    assert.equal(preferred.calls.length, 1)
    assert.deepEqual(requests.slice(before).map(request => request.state), ['anonymous', 'initial'])
    const beforeFailure = requests.length
    const declined = await invoke(['view', 'demo-rfc-package', 'version'], {
      mode: 'unsupported', expect: 1,
    })
    assert.match(declined.stderr, /ECREDENTIALPROVIDER/)
    assert.equal(declined.calls.length, 1)
    assert.deepEqual(requests.slice(beforeFailure).map(request => request.state), ['anonymous'])
    const preferredLogin = await invoke(['login'])
    assert.deepEqual(preferredLogin.calls.map(call => call.request.kind), ['login'])
    assert.equal(await fs.readFile(userconfig, 'utf8'), tokenConfiguration)
    await invoke(['logout'])
    assert.equal(await fs.readFile(userconfig, 'utf8'), tokenConfiguration)
    const otherRegistry = new URL(registry)
    otherRegistry.hostname = 'localhost'
    const logoutConfig = tokenConfiguration +
      `@other:registry=${otherRegistry.href}\n//${otherRegistry.host}/:_authToken=synthetic-default\n`
    await fs.writeFile(userconfig, logoutConfig)
    const failedLogout = await invoke(['logout', '--scope=@other', `--registry=${registry}`], {
      mode: 'unsupported',
    })
    assert.match(failedLogout.stderr, /provider-managed credentials may remain/)
    assert.deepEqual(failedLogout.calls.map(({ request }) => [request.kind, request.registry]),
      [['logout', registry]])
    assert.equal(await fs.readFile(userconfig, 'utf8'), logoutConfig)
    await fs.writeFile(userconfig, tokenConfiguration +
      `${configKey}:certfile=${cert}\n${configKey}:keyfile=${key}\n`)
    const mtls = await invoke(['view', 'mtls-package', 'version', '--json'])
    assert.equal(mtls.calls.length, 1)
    assert.equal(mtls.calls[0].request.retry, false)
    await fs.writeFile(userconfig, configuration)
    console.log('PASS: trusted provider ignores the legacy token without falling back')
    console.log('PASS: explicit provider logout preserves configured tokens even on failure')
    console.log('PASS: provider challenge and retry both retain the configured client certificate')

    const writeProject = join(temp, 'write-project')
    await fs.mkdir(writeProject)
    await fs.writeFile(join(writeProject, 'package.json'), JSON.stringify({
      name: 'demo-write', version: '1.0.0',
    }))
    await fs.writeFile(userconfig, tokenConfiguration)
    for (const [command, path] of [
      [['publish'], '/demo-write'],
      [['stage', 'publish'], '/-/stage/package/demo-write'],
    ]) {
      for (const mode of ['', 'unsupported', 'oidc']) {
        const oidc = mode === 'oidc'
        const publishDeclined = mode === 'unsupported'
        const start = uploads.length
        const result = await invoke([
          ...command, `--registry=${registry}`, '--force', '--ignore-scripts', '--no-provenance',
        ], {
          cwd: writeProject,
          mode,
          expect: publishDeclined ? 1 : 0,
          extraEnv: oidc ? { CI: 'true', GITLAB_CI: 'true', NPM_ID_TOKEN: 'fixture-identity' } : {},
        })
        const attempts = uploads.slice(start)
        assert.deepEqual(attempts.map(upload => [upload.path, upload.auth]), oidc
          ? [[path, 'Bearer fixture-exchanged']]
          : publishDeclined ? [[path, undefined]] : [[path, undefined], [path, 'Bearer demo-initial']])
        assert.deepEqual(result.calls.map(({ request }) =>
          [request.kind, request.permission, request.retry]), oidc ? [] : [['get', 'read-write', false]])
        const body = attempts[0].body
        assert.ok(Object.keys(JSON.parse(body.toString('utf8'))._attachments).length)
        if (publishDeclined) {
          assert.match(result.stderr, /ECREDENTIALPROVIDER/)
        } else if (oidc) {
          assert.doesNotMatch(result.stdout + result.stderr, /fixture-(identity|exchanged)/)
        } else {
          assert.deepEqual(attempts[1].body, body, 'the challenged upload must replay the same body')
        }
      }
    }
    await fs.writeFile(userconfig, configuration)
    console.log('PASS: local publish and stage publish replay intact bodies with read-write auth; OIDC wins')

    await fs.writeFile(userconfig, configuration.replace('registry=https:', 'registry=http:'))
    const insecure = await invoke(['view', 'demo-rfc-package', 'version'], { expect: 1 })
    assert.equal(insecure.calls.length, 0)
    assert.match(insecure.stderr, /HTTPS/)
    console.log('PASS: non-HTTPS provider registries are rejected')
    console.log(`Validated npm ${manifest.version}; all requests used an isolated synthetic registry.`)
  } finally {
    if (server?.listening) {
      server.closeAllConnections()
      await new Promise(resolve => server.close(resolve))
    }
    await fs.rm(temp, { recursive: true, force: true })
  }
}

main().catch(error => {
  console.error(error)
  process.exitCode = 1
})
