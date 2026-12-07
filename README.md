# skein-onboard

The host's **BRC-169 server**, a [skein](https://github.com/shruggr/skein) app (skein `next`,
event-first): it registers handles (`name@domain` → an identity key), keeps each holder's signed
profile, and answers resolve, search and the manifest. Its storage is facts and nothing else; there is
no head. Version **0.8.0**. The instance issues each handle's BRC-52 certificate itself: its own identity
key is the certifier (no host-side certifier, no role, no grant).

## Rows

| path | kind, role | checks | handler |
|---|---|---|---|
| `/onboard/register` | request, `user` | `onboard.registrable` | `onboard.register` |
| `/onboard/profile` | request, `user` | `onboard.profilable` | `onboard.profile` |
| `/onboard/resolve` | read, `anyone` | — | `onboard.resolve` |
| `/onboard/search` | read, `anyone` | — | `onboard.search` |
| `/onboard/manifest.json` | read, `anyone` | — | `onboard.manifest` |

`image/` puts the public paths at the instance's root: `POST /account/register`, `POST /account/profile`,
`GET /manifest.json`, `GET /.well-known/metanet-handles/resolve`, `GET /.well-known/metanet-handles/search`.
Per-deployment settings are `config.onboard` in
`etc/app.json`: `domain`, `origin`, `messagebox`, `name`, `note`, `icon`, `ordfs`.

## Facts

`<h>` a handle (a DNS label), `<hex>` an identity key in lower-case hex. The kernel adds `kind: "event"`,
`event`, `app: "onboard"`.

| name | one per | fields |
|---|---|---|
| `onboard/handle/<h>` | issue | `{handle, domain, subject: bytes(33), messagebox, serialNumber, at, request: CID}` |
| `onboard/key/<hex>` | key (its first registration) | `{handle, subject, at, request}` |
| `onboard/certificate/<h>` | issue | `{handle, domain, subject, messagebox, serialNumber, binding: CID, certificate, holder: {certificate, keyringForSubject}, at, request}` |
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
two registrations of one name racing, the second is checked again and refused. The step issues the
certificate as the instance — the resolver's copy (fields base64 of the plaintext) and the holder's (fields
encrypted, each field key encrypted for the subject: `keyringForSubject`), each the JSON shape `{type,
serialNumber, subject, certifier, revocationOutpoint, fields: {handle, domain}, signature}` (keys hex;
`revocationOutpoint` the disabled `00…00.0`; `certifier` the instance's identity key) — then emits the
binding, the key's fact (first time) and `onboard/certificate/<h>`, and answers `{handle, domain,
identityKey, messagebox, certificate: <the holder's copy>, keyringForSubject}`. A key registering its own
handle again gets a new certificate (a new serial, the handle's messagebox kept).

NOT BUILT YET (held, 2026-12-07): the issuing itself (`issue` in `src/main.zig`) waits on the owner's
decision of how an app reaches the key operations (signer calls: createSignature for each copy, encrypt of
each field key for the subject). Until then a registration that passes its check fails in its step, before
anything is written.

## Reading

- `GET /.well-known/metanet-handles/resolve?handle=` — BRC-169 §5.2 from the latest binding, certificate
  (the resolver's copy) and profile; 404 `handle-not-found`; 503 `unavailable` while a handle has no
  certificate yet; 400 `malformed-handle`.
- `GET /.well-known/metanet-handles/search?q=&limit=` — handles starting with `q` (a-z 0-9 -), in handle
  order, at most `limit` (≤ 100), `truncated`; display names are not matched.
- `GET /manifest.json` — §5.1; `metanet.trust.publicKey` the instance's own identity key (`self.identity`).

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
