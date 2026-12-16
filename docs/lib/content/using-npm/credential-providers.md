---
title: credential-providers
section: 7
description: Experimental credential-provider proof of concept
---

# Credential providers (experimental)

This local proof of concept is based on npm 12.2.2 and implements the proposed
[credential provider RFC](https://github.com/embetten/rfcs-1/blob/users/embetten/credential-provider-plugin-updated/accepted/0000-credential-provider-plugin.md).
It is not an official npm release or a ratified protocol.

Configure one provider executable per HTTPS registry in your user or global
configuration file:

```ini
//registry.example.com/:credentialProvider=C:\Tools\provider.exe
```

Builtin configuration is also trusted. Project, environment, and direct CLI
provider settings are ignored with warnings. A trusted provider takes precedence
over an auth token for the same registry; npm does not send the token or fall
back to it if the provider fails. Registry-scoped TLS client certificates and
keys still apply to provider-backed requests: the provider supplies HTTP
credentials, while mTLS uses the request destination's TLS configuration.
The provider must be directly executable: no command
arguments, shell strings, relative paths, or Windows `.cmd`/`.bat` wrappers.
Providers are trusted programs running as the current user, not sandboxed plugins.

Requests use `versions: [1]`; responses use lowercase `ok` or `err`. A `get`
success includes `ok.v`, `ok.kind`, and bearer or Basic `ok.auth`. Login and
logout successes contain only `ok.v` and `ok.kind`.

The CLI acquires credentials after a replayable request receives `401`, caches
them only for the process lifetime, and refreshes rejected credentials once per
failed request. `403` does not trigger a provider. Streaming bodies are not
replayed, and npm does not replay entire commands. Provider failures do not fall
back to legacy credentials for `get` or `login`.
`npm logout --registry <url>` selects the explicit registry over a scope mapping.
For a provider-backed registry, logout is best effort: npm clears its in-memory
provider credentials and delegates cache or session cleanup to the provider.
It never revokes or removes configured credentials on this path and warns if
provider-managed credentials may remain. Cancellation never falls back.

Use `--no-interactive` or `npm_config_interactive=false` for unattended operation.
The default provider timeout is 120 seconds; trusted configuration may set
`credentialProviderTimeoutMs` globally or per registry. Provider stdout is bounded
to 1 MiB and must be exactly one valid UTF-8 JSON response. Returned credentials
are not written to npm configuration.

## Concurrency and repeated installs

Registry requests remain parallel.
Only provider processes are serialized within one npm process, and simultaneous challenges for the same provider, registry scope, and permission share one invocation.
Requests with cached credentials do not wait behind an unrelated provider invocation.
A slow provider can still delay other uncached scopes in the provider queue.
Canceling one request does not cancel an acquisition still needed by other
requests. Command shutdown cancels the active acquisition and skips queued
provider calls.

The same executable can serve multiple feeds with different accounts. Set
`credentialProviderAccountHint` alongside the provider entry for each feed,
for example:

```ini
//registry.example.com/team-a/:credentialProvider=C:\Tools\provider.exe
//registry.example.com/team-a/:credentialProviderAccountHint=account-a
//registry.example.com/team-b/:credentialProvider=C:\Tools\provider.exe
//registry.example.com/team-b/:credentialProviderAccountHint=account-b
```

The hint is advisory; the provider selects the account. npm keeps each feed's
credentials separate even when both use the same executable. Use
`--loglevel=info` to see the feed URL and whether npm is acquiring or refreshing
credentials. npm's provider log does not include the account hint or token.
Providers should also identify the feed in their own prompts.

An in-flight request may reject old credentials after another request has refreshed them.
It reuses the newer credentials without another refresh, and its delayed terminal failure cannot evict newer cached credentials.
Queued read/write refreshes preserve credentials refreshed by one another while still clearing all old permission variants.
Retries remain bounded per failed request; npm never restarts the entire install.

Each `npm install` command runs in a separate process with a fresh provider cache.
The provider owns secure storage between commands and coordination between simultaneous npm processes.
An install served entirely from npm's package cache may not need authentication at all.
Mutating operations may need a separate read-write cache entry.
Permission follows operation intent rather than HTTP method alone: npm 12.2.2 explicitly marks its audit POST as read-only, allowing it to reuse package-fetch credentials.
Without an explicit permission, GET and HEAD use `read-only` and other methods use `read-write`, including when the fetch layer selects the method for a redirect.

Package scopes such as `@tools` can route requests through `@tools:registry`,
but do not grant provider access. npm looks up the provider using the actual
request URL and sends the matched registry base URL and the operation's
permission (`read-only` for package fetches). An `npx` command can fetch from
multiple feeds this way. A tarball URL outside those configured feeds does not
inherit their provider credentials.

On a provider-backed redirect, npm matches each HTTPS destination against trusted provider configuration, even when only the path changes.
npm does not forward the original provider authorization across origins, provider scopes, or permissions, or from HTTPS to HTTP.
These rules do not change legacy `.npmrc` authentication or redirect behavior, including for HTTP registries.
