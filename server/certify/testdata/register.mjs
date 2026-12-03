// The certifier service's proof clients (skein-onboard server/certify tests): a stock wallet as the 1sat
// accounts page uses it (@bsv/sdk AuthFetch over a ProtoWallet: the manifest, register, resolve) and, with
// a 1sat-sdk checkout, the stock @bsv/wallet-toolbox Wallet acquiring the certificate (`direct`), built
// from that checkout READ ONLY, run in place: 1sat-sdk's StorageBunSqlite on node:sqlite, in memory.
//
// Usage: node register.mjs <origin> <node_modules with @bsv/sdk> <JSON config>
//   {mode: "key", master: <hex>}                      → {certifier: <hex>} (@bsv/sdk's KeyDeriver)
//   {mode: "register", a: <hex>, name, expect: 200 | 202, oneSat?: <dir>, noManifest?: true (no certifier granted: 503)}
//   {mode: "inflight", a: <hex>}                      A's alice twice at once; B's bob and C's carol at once
//   {mode: "resolve", a: <hex>, name}
// Prints one JSON line. Any expectation not met: the error on stderr, exit 1. No network call but to the
// origin given.
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [origin, modules, cfgText] = process.argv.slice(2)
const cfg = JSON.parse(cfgText)
const domain = 'localhost'
const HANDLE_TYPE = 'XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8='

function expect (cond, what) { if (!cond) throw new Error(what) }

const req = createRequire(join(modules, '_.js'))
const { AuthFetch, ProtoWallet, PrivateKey, KeyDeriver, Certificate, MasterCertificate, Utils } = await import(req.resolve('@bsv/sdk'))

if (cfg.mode === 'key') {
  const k = new KeyDeriver(PrivateKey.fromHex(cfg.master)).derivePrivateKey([2, 'skein provider'], 'certifier', 'self')
  process.stdout.write(JSON.stringify({ certifier: k.toPublicKey().toString() }) + '\n')
  process.exit(0)
}

const who = (k) => ({ key: k, hex: k.toPublicKey().toString(), wallet: new ProtoWallet(k), af: new AuthFetch(new ProtoWallet(k)) })

async function getJson (path) {
  const r = await fetch(`${origin}${path}`, { headers: { accept: 'application/json' } })
  let body
  try { body = await r.json() } catch { body = undefined }
  return { status: r.status, body }
}

async function register (p, name) {
  const { signature } = await p.wallet.createSignature({
    protocolID: [2, 'skein register'], keyID: name, counterparty: 'anyone',
    data: Utils.toArray(`register ${name}@${domain}`, 'utf8')
  })
  const body = { username: name, identityKey: p.hex, signature: Utils.toHex(signature) }
  const r = await p.af.fetch(`${origin}/account/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
  let v
  try { v = await r.json() } catch { v = undefined }
  return { status: r.status, body: v }
}

let manifestKey = ''
async function manifest () {
  const r = await getJson('/manifest.json')
  expect(r.status === 200, `manifest: ${r.status} ${JSON.stringify(r.body)}`)
  manifestKey = r.body.metanet.trust.publicKey
  return manifestKey
}

/** The page's checks of a registration answer (1sat-accounts src/wallet.ts:133-135, 72-90). */
async function pageChecks (p, name, v) {
  const c = v.certificate
  expect(c?.type === HANDLE_TYPE && c.subject === p.hex && c.certifier === manifestKey, `${name}: no handle certificate for the key from the manifest's certifier: ${JSON.stringify(v)}`)
  expect(v.handle === name && v.domain === domain && v.identityKey === p.hex, `${name}: answer ${JSON.stringify(v)}`)
  const cert = new Certificate(c.type, c.serialNumber, c.subject, c.certifier, c.revocationOutpoint, c.fields, c.signature)
  expect(await cert.verify(), `${name}: the holder's copy does not verify`)
  const f = await MasterCertificate.decryptFields(p.wallet, v.keyringForSubject, c.fields, c.certifier)
  expect(f.handle === name && f.domain === domain, `${name}: decrypted ${JSON.stringify(f)}`)
  return c.serialNumber
}

/** A resolution as a resolver checks it (BRC-169 §4.1). */
async function resolverChecks (p, name) {
  const r = await getJson(`/.well-known/metanet-handles/resolve?handle=${name}`)
  expect(r.status === 200, `resolve ${name}: ${r.status} ${JSON.stringify(r.body)}`)
  const c = r.body.certificate
  expect(r.body.identityKey === p.hex && c.subject === p.hex && c.certifier === manifestKey && c.type === HANDLE_TYPE, `resolve ${name}: ${JSON.stringify(r.body)}`)
  expect(Utils.toUTF8(Utils.toArray(c.fields.handle, 'base64')) === name && Utils.toUTF8(Utils.toArray(c.fields.domain, 'base64')) === domain, `resolve ${name}: fields ${JSON.stringify(c.fields)}`)
  const cert = new Certificate(c.type, c.serialNumber, c.subject, c.certifier, c.revocationOutpoint, c.fields, c.signature)
  expect(await cert.verify(), `resolve ${name}: the resolver's copy does not verify`)
  return c.serialNumber
}

/** The stock @bsv/wallet-toolbox Wallet of the 1sat-sdk checkout acquires the answer (`direct`). */
async function toolboxAcquire (oneSat, priv, v) {
  const wn = join(oneSat, 'packages', 'wallet-node')
  const tr = createRequire(join(wn, 'node_modules', '_.js'))
  const tb = await import(tr.resolve('@bsv/wallet-toolbox'))
  const tsdk = await import(tr.resolve('@bsv/sdk'))
  const { StorageBunSqlite } = await import(pathToFileURL(join(wn, 'dist', 'storage-bun-sqlite.js')).href)
  const kd = new tsdk.KeyDeriver(tsdk.PrivateKey.fromHex(priv))
  const opts = tb.StorageProvider.createStorageBaseOptions('main')
  opts.feeModel = { model: 'sat/kb', value: 1 }
  const st = new StorageBunSqlite({ ...opts, filename: ':memory:' })
  await st.migrate('wallet', tsdk.PrivateKey.fromRandom().toPublicKey().toString())
  const mgr = new tb.WalletStorageManager(kd.identityKey)
  await mgr.addWalletStorageProvider(st)
  await st.makeAvailable()
  const w = new tb.Wallet({ chain: 'main', keyDeriver: kd, storage: mgr })
  const c = v.certificate
  await w.acquireCertificate({
    acquisitionProtocol: 'direct', type: c.type, serialNumber: c.serialNumber, certifier: c.certifier,
    revocationOutpoint: c.revocationOutpoint, fields: c.fields, signature: c.signature,
    keyringRevealer: 'certifier', keyringForSubject: v.keyringForSubject
  })
  const { certificates } = await w.listCertificates({ types: [HANDLE_TYPE], certifiers: [c.certifier] })
  expect(certificates.length === 1 && certificates[0].serialNumber === c.serialNumber && certificates[0].subject === kd.identityKey, `toolbox: listCertificates ${JSON.stringify(certificates)}`)
  const f = await tsdk.MasterCertificate.decryptFields(w, certificates[0].keyring, certificates[0].fields, certificates[0].certifier)
  expect(f.handle === v.handle && f.domain === domain, `toolbox: decrypted ${JSON.stringify(f)}`)
  const pkg = JSON.parse((await import('node:fs')).readFileSync(join(tr.resolve('@bsv/wallet-toolbox').split('/out/')[0], 'package.json'), 'utf8'))
  await st.destroy?.()
  return `@bsv/wallet-toolbox ${pkg.version}`
}

const A = cfg.a ? who(PrivateKey.fromHex(cfg.a)) : undefined
const out = { mode: cfg.mode, manifest: cfg.noManifest ? '' : await manifest() }

if (cfg.mode === 'register') {
  const r = await register(A, cfg.name)
  expect(r.status === cfg.expect, `register ${cfg.name}: want ${cfg.expect}, got ${r.status} ${JSON.stringify(r.body)}`)
  if (r.status === 200) {
    out.serial = await pageChecks(A, cfg.name, r.body)
    out.resolved = await resolverChecks(A, cfg.name)
    if (cfg.oneSat) out.toolbox = await toolboxAcquire(cfg.oneSat, cfg.a, r.body)
  } else {
    expect(r.body?.status === 'accepted' && r.body?.thread, `register ${cfg.name}: ${JSON.stringify(r.body)}`)
  }
}

if (cfg.mode === 'inflight') {
  const B = who(PrivateKey.fromRandom())
  const C = who(PrivateKey.fromRandom())
  const rs = await Promise.all([register(A, 'alice'), register(A, 'alice'), register(B, 'bob'), register(C, 'carol')])
  const ps = [A, A, B, C]
  const names = ['alice', 'alice', 'bob', 'carol']
  out.serials = []
  for (const [i, r] of rs.entries()) {
    expect(r.status === 200, `in flight ${names[i]}: ${r.status} ${JSON.stringify(r.body)}`)
    out.serials.push(await pageChecks(ps[i], names[i], r.body))
  }
  expect(new Set(out.serials).size === 4, `four serials: ${out.serials}`)
}

if (cfg.mode === 'resolve') out.resolved = await resolverChecks(A, cfg.name)

process.stdout.write(JSON.stringify(out) + '\n')
