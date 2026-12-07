# skein-onboard

The host's **BRC-169 server**, a [skein](https://github.com/shruggr/skein) app (skein `next`,
event-first): it registers handles (`name@domain` → an identity key), keeps each holder's signed
profile, and answers resolve, search and the manifest. Its storage is facts and nothing else; there is
no head. Version **0.7.0**. The certificates are issued by the host's certifier, a service outside the
instance (go-sdk's BRC-52 code over the host's certifier key); this app decides every binding and keeps
what the certifier hands back.

## Rows

| path | kind, role | checks | handler |
|---|---|---|---|
| `/onboard/register` | request, `user` | `onboard.registrable` | `onboard.register` |
| `/onboard/profile` | request, `user` | `onboard.profilable` | `onboard.profile` |
| `/onboard/certified` | request, `onboard.certifier` | `onboard.certifiable` | `onboard.certified` |
| `/onboard/imported` | request, `onboard.certifier` | `onboard.importable` | `onboard.imported` |
| `/onboard/resolve` | read, `anyone` | — | `onboard.resolve` |
| `/onboard/search` | read, `anyone` | — | `onboard.search` |
| `/onboard/manifest.json` | read, `anyone` | — | `onboard.manifest` |

`image/` puts the public paths at the instance's root: `POST /account/register`, `POST /account/profile`,
`GET /manifest.json`, `GET /.well-known/metanet-handles/resolve`, `GET /.well-known/metanet-handles/search`.
The certifier's key is granted `onboard.certifier` per deployment (`etc/config.json` `grants` of the image
a host is made from, or root's `kernel.grant`). Per-deployment settings are `config.onboard` in
`etc/app.json`: `domain`, `origin`, `messagebox`, `name`, `note`, `icon`, `ordfs`.

## Facts

`<h>` a handle (a DNS label), `<hex>` an identity key in lower-case hex. The kernel adds `kind: "event"`,
`event`, `app: "onboard"`.

| name | one per | fields |
|---|---|---|
| `onboard/handle/<h>` | issue | `{handle, domain, subject: bytes(33), messagebox, serialNumber, at, request: CID}` |
| `onboard/key/<hex>` | key (its first registration) | `{handle, subject, at, request}` |
| `onboard/issue` | issue | `{handle, domain, subject, messagebox, serialNumber, binding: CID, at, request}` |
| `onboard/certificate/<h>` | certified issue | `{handle, domain, subject, messagebox, serialNumber, issue: CID, binding: CID, certificate, holder: {certificate, keyringForSubject}, at, request}` |
| `onboard/certificate/<h>` | imported registration | `{handle, domain, subject, messagebox, serialNumber, binding: CID, certificate, at, request}` (no `issue`, no `holder`) |
| `onboard/certified` | certified issue | `{handle, serialNumber, issue: CID, place: {s, i, thread}, at, request}` |
| `onboard/profile/<h>` | profile written | `{handle, subject, profile: bytes, signature: bytes, at, request}` |

The serial number is base64 of the SHA-256 digest the registration request record's CID names.

## Registering

`POST /account/register` over a BRC-104 session, JSON `{username, identityKey, signature}`: `identityKey`
the session's, `signature` the key's under `[2, "skein register"]`, key ID the username, counterparty
anyone, over `register <username>@<domain>`. `registrable` refuses, with nothing written (the host's
`{status: "error", code, description}`): 405 `ERR_METHOD`, 401 `ERR_UNSIGNED`, 400
`ERR_INVALID_REGISTRATION`, 403 `ERR_IDENTITY_MISMATCH`, 401 `ERR_REGISTRATION_SIGNATURE`, 409
`ERR_HANDLE_RESERVED` (`id`, `host`), 409 `ERR_KEY_HAS_HANDLE`, 409 `ERR_HANDLE_TAKEN`, 503
`ERR_NO_MESSAGEBOX`. The commit lands only if the instance's head is still the one the check read, so of
two registrations of one name racing, the second is checked again and refused. The step emits the binding, the key's fact (first time), the issue, and
waits on `onboard/certificate/<h>`. A key registering its own handle again gets a new issue (a new serial,
the handle's messagebox kept).

The certifier reads `onboard/issue` from its marker and hands each certificate in as a `signed` request
(the kernel's scheme: `[2, "metanet handles envelope"]`, key `send`, counterparty anyone, over dag-cbor
`{sender, recipient, nonce, payload}`): `POST /onboard/certified`, `content-type: application/cbor`, body
`{issue: <the issue fact's CID>, place: <its place>, certificate: <the resolver's copy>, holder:
{certificate: <the holder's copy>, keyringForSubject: {handle, domain}}}`. Each copy is the JSON shape
`{type, serialNumber, subject, certifier, revocationOutpoint, fields: {handle, domain}, signature}` (text;
keys hex; `revocationOutpoint` the disabled `00…00.0`); `certifiable` checks each names the issue's type,
serial and subject, the sender as certifier, and (the resolver's copy) base64 of the issue's handle and
domain; refusals 400 `ERR_CERTIFIED_BODY`, `ERR_NO_ISSUE`, `ERR_CERTIFICATE`, 409 `ERR_CERTIFIED`. The
step emits `onboard/certificate/<h>` and `onboard/certified` and answers `{certified: <serial>}`; the
certificate fact resumes the waiting registration, which answers `{handle, domain, identityKey,
messagebox, certificate: <the holder's copy>, keyringForSubject}`.

## Importing

A host on the same master key as an earlier host (so the same certifier key) files that host's
registrations as they are, so the certificates their holders keep stay the ones in use: the host's
one-time import (`certify.Import`, below; in 1sat-accounts `skein-accounts import`) hands each in as a
`signed` request from the certifier key: `POST /onboard/imported`, `content-type: application/cbor`,
`{handle, identityKey: <hex>, certificate: <the resolver's copy, exactly as issued>}`. The import has
checked the certificate's signature with go-sdk before; `importable` (the row's check) checks its shape,
its subject the identityKey, its fields base64 of the handle and this domain, its certifier the sender, and
refuses, nothing written: 405 `ERR_METHOD`, 401 `ERR_UNSIGNED`, 400 `ERR_IMPORT_BODY`, 409
`ERR_HANDLE_RESERVED`, 400 `ERR_CERTIFICATE`, 409 `ERR_HANDLE_TAKEN` (another key holds the handle), 409
`ERR_IMPORTED` (this certificate is filed already), 409 `ERR_REGISTERED` (the handle is this key's here with
another certificate), 409 `ERR_KEY_HAS_HANDLE`, 503 `ERR_NO_MESSAGEBOX`. The step emits the binding (its
serial the certificate's, its messagebox the configured one), the key's fact and the certificate fact, and
answers `{handle, identityKey, imported: <serial>}`. It emits no `onboard/issue` and no
`onboard/certified`: the certifier issues nothing for it. An imported registration has no holder's copy
here (its holder has it from the host that issued it); its holder may register the handle again for a new
certificate. A holder's signed profile is carried by the import through `POST /onboard/profile`, unchanged.

## Reading

- `GET /.well-known/metanet-handles/resolve?handle=` — BRC-169 §5.2 from the latest binding, certificate
  (the resolver's copy) and profile; 404 `handle-not-found`; 503 `unavailable` while a handle has no
  certificate yet; 400 `malformed-handle`.
- `GET /.well-known/metanet-handles/search?q=&limit=` — handles starting with `q` (a-z 0-9 -), in handle
  order, at most `limit` (≤ 100), `truncated`; display names are not matched.
- `GET /manifest.json` — §5.1; `metanet.trust.publicKey` the one holder of `onboard.certifier` (else 503).

## Building

Zig 0.16.0 (mise). The SDK is the local `../wt-skein-sdk-next` worktree (a path dependency while skein
`next` is local).

```
zig build test   # natively
zig build bin    # bin/onboard.wasm (committed; reproducible)
zig build dist   # zig-out/dist/onboard: the folder image/etc/apps.json installs
```

An instance is made through a running `skein run`'s host instance (skein design section 8): the run names the
image (`skein run -home <home> -network <main|test|regtest> -image onboard=<this folder>/image`), a wallet claims the host instance
(`1sat authfetch POST http://host.localhost:<port>/kernel/claim --body-hex a0`: its first claimant is root) and
asks `1sat authfetch POST http://host.localhost:<port>/host/create --body '{"handle":"accounts","image":"onboard"}'`.
The key that signed the create is root of the new instance.

## The certifier service (`server/certify`)

A Go module beside the app (`github.com/shruggr/skein-onboard/server`; gohost by `replace` to
`../../wt-skein-next/gohost` while skein `next` is local): the host-side service that issues the
certificates. It is a notice consumer of a gohost host (`host.Config.Notices`): an `emit` of
`onboard/issue` (or a `failed` notice) wakes the instance's follower, which reads `onboard/issue` from its
marker (after a start: the `place` of `latest onboard/certified`), makes both BRC-52 copies with go-sdk's
`auth/certificates`, and hands each in as a `signed` request to `/onboard/certified` through
`Front.ServeRecord`. At `Start` it scans every instance holding the onboard app, so an issue left from
before a restart is certified with no new notice.

```go
svc := certify.New(certify.Config{Log: log})
h, err := host.Start(ctx, host.Config{Home: home, Notices: svc.Notices /* , … */})
key, err := certify.KeyFromHome(home) // after host.Start: <home>/master.key, never made here
err = svc.Start(h, key)
// … serve h.Front() …
svc.Close() // then h.Front().Stopping(), the HTTP server's Shutdown, h.Stop
```

`certify.ParseAnswers` reads an import file (a JSON array of BRC-169 resolutions) and `certify.Import(ctx,
h, key, instance, answers)` files them (see "Importing"): every certificate verified with go-sdk
(`Certificate.Verify`) against the certifier key first — one failing, nothing is handed in — then each
handed in to `/onboard/imported`, an answer imported before skipped (409 `ERR_IMPORTED`), and its profile,
when the resolution carries one and the handle has none here, handed to `/onboard/profile` as it is.

The key is the master key's BRC-42 child `[2, "skein provider"]`, key ID `certifier`, counterparty self
(the released host's), so a host keeping its `master.key` keeps its certifier. Its public key
(`svc.PublicKey()`, or `certify.KeyFromHome(home).PubKey()`) is granted the role `onboard.certifier` by the
image the instance is made from (`etc/config.json` `{"grants": {"onboard.certifier": ["<hex>"]}}`) or by
root's `kernel.grant`; the app's manifest publishes it.

Tests (`cd server && go test -race ./...`, after `zig build dist`): `SKEIN_NODE_MODULES` (a node_modules
with `@bsv/sdk`) for the stock-client parts; `SKEIN_1SAT_SDK_DIR` (a 1sat-sdk checkout, read only) for the
stock `@bsv/wallet-toolbox` Wallet acquiring the certificate.
