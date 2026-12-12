# skein-onboard

The host's **BRC-169 server**, a [skein](https://github.com/shruggr/skein) app (skein `next`,
event-first): it registers handles (`name@domain` → an identity key), keeps each holder's signed
profile, and answers resolve, search and the manifest. Its storage is facts and nothing else; there is
no head. Version **0.8.0**. A program of the step model (`sk.program`): the classes `register` and
`profile`, the checks `registrable` and `profilable`, the reads `resolve`, `search` and `manifest`. The
instance issues each handle's BRC-52 certificate itself, in the registration's own thread: its own
identity key is the certifier (no host-side certifier, no role, no grant). The only thing it asks of the
host is key work, through the signer app (skein-signer), each operation a signing thread the
registration waits on.

## Rows

| path | kind, role | checks | class or read |
|---|---|---|---|
| `/onboard/register` | request, `user` | `onboard.registrable` | `onboard.register` |
| `/onboard/profile` | request, `user` | `onboard.profilable` | `onboard.profile` |
| `/onboard/resolve` | read, `anyone` | — | `onboard.resolve` |
| `/onboard/search` | read, `anyone` | — | `onboard.search` |
| `/onboard/manifest.json` | read, `anyone` | — | `onboard.manifest` |

`image/` puts the public paths at the instance's root: `POST /account/register`, `POST /account/profile`,
`GET /manifest.json`, `GET /.well-known/metanet-handles/resolve`, `GET /.well-known/metanet-handles/search`.
It installs the signer app beside onboard: an image that installs onboard needs it (each signing thread's one
step asks the host's wallet for the instance's key; no route is needed for it). Its `etc/routes.json` carries
skein's handshake row (`POST /.well-known/auth`, role `anyone`, `kernel.session`): the BRC-104 sessions
`/account/register` and `/account/profile` need are the instance's facts, made by that row.

`etc/app.json` names the key work onboard may ask the signer app for, by purpose (level and protocol; the
other party is not part of it): `calls: {"signer": ["2/certificate signature", "2/certificate field
encryption"]}`. Root approves them at install.
Per-deployment settings are `config.onboard` in
`etc/app.json`: `domain`, `origin`, `messagebox`, `name`, `note`, `icon`, `ordfs` (read by path, the installed
file `onboard/app/etc/app.json`).

## Facts

`<h>` a handle (a DNS label), `<hex>` an identity key in lower-case hex. The kernel adds `kind: "event"`,
`event`, `app: "onboard"`.

| name | one per | fields |
|---|---|---|
| `onboard/handle/<h>` | issue | `{handle, domain, subject: bytes(33), messagebox, serialNumber, at}` |
| `onboard/key/<hex>` | key (its first registration) | `{handle, subject, at}` |
| `onboard/certificate/<h>` | issue | `{handle, domain, subject, messagebox, serialNumber, certificate, holder: {certificate, keyringForSubject}, at}` (the issue's `onboard/handle/<h>` is the one with the same `serialNumber`) |
| `onboard/profile/<h>` | profile written | `{handle, subject, profile: bytes, signature: bytes, at}` |

The serial number, the two field keys and their IVs are drawn from the step's randomness in the
registration's `start` (repeatable from the log) and carried in the thread's fields to `finish`.

## Registering

`POST /account/register` over a BRC-104 session, JSON `{username, identityKey, signature}`: `identityKey`
the session's, `signature` the key's under `[2, "skein register"]`, key ID the username, counterparty
anyone, over `register <username>@<domain>`. `registrable` refuses, with nothing written (the host's
`{status: "error", code, description}`): 405 `ERR_METHOD`, 401 `ERR_UNSIGNED`, 400
`ERR_INVALID_REGISTRATION`, 403 `ERR_IDENTITY_MISMATCH`, 401 `ERR_REGISTRATION_SIGNATURE`, 409
`ERR_HANDLE_RESERVED` (`id`, `host`), 409 `ERR_KEY_HAS_HANDLE`, 409 `ERR_HANDLE_TAKEN`, 503
`ERR_NO_MESSAGEBOX`. The check's reads are the commit's conditions, so of two registrations of one name
racing, the second is checked again and refused. A pass hands the check's decision on (`Passed`: the
handle, the subject, the messagebox, whether the key is new); the class decides nothing again.

The class `register` issues the certificate as the instance, in two copies: the resolver's (fields base64 of the
plaintext) and the holder's (fields encrypted in the app with their field keys, AES-256-GCM; each field key
encrypted for the subject: `keyringForSubject`), each the JSON shape `{type, serialNumber, subject,
certifier, revocationOutpoint, fields: {handle, domain}, signature}` (keys hex; `revocationOutpoint` the
disabled `00…00.0`; `certifier` the instance's identity key, `self.identity`). The bytes are bsvz's BRC-52
code (`bsvz.auth.certificates`).

The four key operations (createSignature of each copy under `[2, "certificate signature"]`, counterparty
anyone, over the copy's preimage digest; encrypt of each field key under `[2, "certificate field
encryption"]`, key ID the field name, counterparty the registrant) are BRC-100 frames (`keyRequests`)
launched as signing threads through the signer app.

- `start`: the draw made, the binding and the key's fact (first time) stated (`s.state`), the four signing
  threads launched (`signer.launch(s, frame)`); it waits on all four (`finish`), the draw in its fields.
- `finish` runs once all four are at rest, on their outcomes in order. A failed operation fails the
  thread: no certificate is stated. Both copies are checked against `self.identity` (bsvz's
  `Certificate.verify`, as anyone checks it; an encrypted field key is the host's answer, encrypted for
  the registrant, it cannot be checked here); it states `onboard/certificate/<h>` and answers `{handle,
  domain, identityKey, messagebox, certificate: <the holder's copy>, keyringForSubject}`.

A key registering its own handle again gets a new certificate (a new serial, the handle's messagebox kept).
If a registration fails after its `start`, the binding stands with no certificate (resolve answers 503
`unavailable`) until the key registers again.

## Profiles

`POST /account/profile` over a BRC-104 session, JSON `{handle, record (base64), signature (hex)}`, the
record signed by the handle's key. `profilable` checks it against the handle's latest binding and passes
the handle and subject; the class `profile` reads the record and signature again from its own request's
body, states `onboard/profile/<h>` and answers.

## Reading

- `GET /.well-known/metanet-handles/resolve?handle=` — BRC-169 §5.2 from the latest binding, certificate
  (the resolver's copy) and profile; 404 `handle-not-found`; 503 `unavailable` while a handle has no
  certificate yet; 400 `malformed-handle`.
- `GET /.well-known/metanet-handles/search?q=&limit=` — handles starting with `q` (a-z 0-9 -), in handle
  order, at most `limit` (≤ 100), `truncated`; display names are not matched.
- `GET /manifest.json` — §5.1; `metanet.trust.publicKey` the instance's own identity key (`self.identity`).

## Building

Zig 0.16.0 (mise). The SDK is the local `../wt-skein-sdk-next` worktree (a path dependency while skein
`next` is local; it pins bsvz main with the certificate code). The image installs the signer app from the
sibling `../wt-skein-signer-next` tree, as the Open Exchange images do.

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
