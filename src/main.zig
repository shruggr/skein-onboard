//! onboard: the host's BRC-169 server, a skein app (skein next, event-first). It registers handles
//! (name@domain → an identity key), issues each its BRC-52 certificate AS THE INSTANCE, keeps each
//! holder's signed profile, and answers resolve, search and the manifest from the event index. Its
//! storage is facts and nothing else: no head.
//!
//! The rows (etc/app.json; the image puts the public paths at its root, image/etc/apps.json):
//!
//!   POST /onboard/register   request, role user, check onboard.registrable → class register
//!   POST /onboard/profile    request, role user, check onboard.profilable → class profile
//!   GET  /onboard/resolve    read, anyone → resolve       (BRC-169 §5.2, §5.3)
//!   GET  /onboard/search     read, anyone → search        (BRC-169 §5.6, by handle prefix)
//!   GET  /onboard/manifest.json  read, anyone → manifest  (BRC-169 §5.1: the instance's key)
//!
//! The facts (`<h>` a handle, a DNS label; `<hex>` an identity key in lower-case hex):
//!
//!   onboard/handle/<h>       one per issue: {handle, domain, subject, messagebox, serialNumber, at}
//!   onboard/key/<hex>        the key's one handle, on its first registration: {handle, subject, at}
//!   onboard/certificate/<h>  one per issue: {handle, domain, subject, messagebox, serialNumber,
//!                            certificate, holder: {certificate, keyringForSubject}, at} — the issue's
//!                            handle fact is the one with its serialNumber
//!   onboard/profile/<h>      one per profile written: {handle, subject, profile, signature, at}
//!
//! A program of the step model (sk.program): the classes `register` and `profile`, the checks
//! `registrable` and `profilable`, the reads `resolve`, `search` and `manifest`.
//!
//! A registration: `registrable` refuses (nothing written) a malformed body, a key other than the
//! caller's, a registration signature that does not verify, a reserved name, a key holding another
//! handle, a handle another key holds — as the row's check, whose reads are the commit's conditions
//! (of two racing registrations of a name the second is checked again and refused) — and hands its
//! decision on (`Passed`), so the class decides nothing again. The class `register` issues the
//! certificate, both copies, AS THE INSTANCE (the certifier is the instance's identity key,
//! `self.identity`), asking the host only for key work. Its `start` draws the serial number, the
//! field keys and their IVs from the step's randomness, states the binding and the key's fact (first
//! time), launches the four key operations as signing threads through the signer app (createSignature
//! of each copy, encrypt of each field key for the registrant) and waits on all four with its draw in
//! its fields. Its `finish` runs once all four are at rest, on their outcomes in order: both copies
//! are checked against `self.identity`, the certificate fact stated, the holder's copy answered. A
//! failed key operation, or a signature that does not verify, fails the thread: no certificate. The
//! names onboard may ask the signer app under are in etc/app.json `calls` (level + protocol).
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const app = @import("app");
const dagjson = @import("dagjson");
const signer = @import("signer");
const bsvz = @import("bsvz");
const certs = bsvz.auth.certificates;
const ec = bsvz.primitives.ec;
const kd = bsvz.primitives.key_deriver;
const PW = bsvz.wallet.proto_wallet.ProtoWallet;
const wire = signer.wire;

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
const b64 = std.base64.standard;

pub const NAME = "onboard";

pub const HANDLE_FACT = "onboard/handle/";
pub const KEY_FACT = "onboard/key/";
pub const CERTIFICATE_FACT = "onboard/certificate/";
pub const PROFILE_FACT = "onboard/profile/";

/// BRC-169 §4.5: base64(SHA-256("metanet-handles handle certificate v1")).
pub const HANDLE_TYPE = "XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8=";
/// BRC-52's disabled revocation outpoint (revocation not implemented).
pub const NO_REVOCATION = "0000000000000000000000000000000000000000000000000000000000000000.0";

/// The registration signature: [2, "skein register"], key ID the username, counterparty anyone,
/// over `register <username>@<domain>`.
pub const REGISTER_PROTOCOL = "skein register";
/// The profile signature (skein #104): [1, "metanet handles profile"], key ID "1", counterparty anyone.
pub const PROFILE_PROTOCOL = "metanet handles profile";
pub const PROFILE_KEY_ID = "1";
pub const HANDLES_VERSION = "1.0";
/// §5.4: how long a resolution may be cached (s).
pub const RESOLUTION_TTL = 300;
pub const RESOLVE_PATH = "/.well-known/metanet-handles/resolve";
pub const SEARCH_PATH = "/.well-known/metanet-handles/search";
pub const SEARCH_MAX = 100;
pub const SEARCH_DEFAULT = 20;
pub const ORDFS_CONTENT = "https://api.1sat.app/content";
/// Labels a registration may not take.
pub const RESERVED = [_][]const u8{ "id", "host" };

pub fn main() u8 {
    return sk.program(spec);
}

/// The program: the two classes, their two checks, the three reads.
pub const spec = .{
    .classes = .{ .register = register, .profile = profile },
    .checks = .{ .registrable = registrable, .profilable = profilable },
    .reads = .{ .resolve = resolveRead, .search = searchRead, .manifest = manifestRead },
};

// ---------------------------------------------------------------- configuration

pub const Config = struct {
    domain: []const u8 = "localhost",
    origin: []const u8 = "",
    name: ?[]const u8 = null,
    note: ?[]const u8 = null,
    icon: ?[]const u8 = null,
    ordfs: []const u8 = ORDFS_CONTENT,
    /// The messagebox URL a new handle is certified with (null: not set — registration refuses).
    messagebox: ?[]const u8 = null,
};

/// `config.onboard` of the app's manifest.
pub fn configFrom(a: Allocator, manifest_rec: Value) !Config {
    const all: Value = manifest_rec.get("config") orelse .null;
    const c: Value = all.get(NAME) orelse .null;
    var out: Config = .{};
    if (Value.str(c.get("domain"))) |d| if (d.len > 0) {
        out.domain = try std.ascii.allocLowerString(a, d);
    };
    out.origin = std.mem.trimEnd(u8, Value.str(c.get("origin")) orelse "", "/");
    if (out.origin.len == 0) out.origin = try std.fmt.allocPrint(a, "https://{s}", .{out.domain});
    out.name = nonEmpty(Value.str(c.get("name")));
    out.note = nonEmpty(Value.str(c.get("note")));
    out.icon = nonEmpty(Value.str(c.get("icon")));
    if (Value.str(c.get("ordfs"))) |o| out.ordfs = std.mem.trimEnd(u8, o, "/");
    out.messagebox = nonEmpty(std.mem.trimEnd(u8, Value.str(c.get("messagebox")) orelse "", "/"));
    return out;
}

fn nonEmpty(s: ?[]const u8) ?[]const u8 {
    const x = s orelse return null;
    return if (x.len == 0) null else x;
}

/// The installed manifest's `config.onboard`, read through the context `c` (a check's, a step's or a
/// read's): the file `onboard/app/etc/app.json`.
fn config(c: anytype) !Config {
    return configFrom(c.a, try app.manifestOf(c, NAME));
}

// ---------------------------------------------------------------- small parts

/// A handle as a host name label: a-z, 0-9 and "-", 1 to 63, no "-" at either end.
pub fn isLabel(s: []const u8) bool {
    if (s.len == 0 or s.len > 63 or s[0] == '-' or s[s.len - 1] == '-') return false;
    for (s) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '-')) return false;
    return true;
}

pub fn isReserved(s: []const u8) bool {
    for (RESERVED) |r| if (eql(u8, r, s)) return true;
    return false;
}

fn isHex(s: []const u8) bool {
    if (s.len == 0 or s.len % 2 != 0) return false;
    for (s) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

pub fn base64(a: Allocator, b: []const u8) ![]u8 {
    const out = try a.alloc(u8, b64.Encoder.calcSize(b.len));
    return @constCast(b64.Encoder.encode(out, b));
}

pub fn unbase64(a: Allocator, s: []const u8) ?[]u8 {
    const n = b64.Decoder.calcSizeForSlice(s) catch return null;
    const out = a.alloc(u8, n) catch return null;
    b64.Decoder.decode(out, s) catch return null;
    return out;
}

/// One query parameter, percent-decoded as URLSearchParams decodes it ("+" a space), or null.
pub fn queryParam(a: Allocator, query: []const u8, key: []const u8) !?[]u8 {
    const q = if (query.len > 0 and query[0] == '?') query[1..] else query;
    var it = std.mem.splitScalar(u8, q, '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=');
        const k = try unescape(a, pair[0 .. eq orelse pair.len]);
        if (!eql(u8, k, key)) continue;
        return try unescape(a, if (eq) |i| pair[i + 1 ..] else "");
    }
    return null;
}

fn unescape(a: Allocator, s: []const u8) ![]u8 {
    var out = std.array_list.Managed(u8).init(a);
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c == '+') {
            try out.append(' ');
        } else if (c == '%' and i + 2 < s.len and std.ascii.isHex(s[i + 1]) and std.ascii.isHex(s[i + 2])) {
            try out.append(std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16) catch unreachable);
            i += 2;
        } else {
            try out.append(c);
        }
    }
    return out.items;
}

/// A 36-byte outpoint (txid in internal order, vout little-endian) as `<txid>_<vout>`.
pub fn outpointText(a: Allocator, b: []const u8) !?[]u8 {
    if (b.len != 36) return null;
    var txid: [32]u8 = undefined;
    for (0..32) |i| txid[i] = b[31 - i];
    const vout = std.mem.readInt(u32, b[32..36], .little);
    return try std.fmt.allocPrint(a, "{s}_{d}", .{ try std.fmt.allocPrint(a, "{x}", .{txid[0..]}), vout });
}

fn concat(a: Allocator, x: []const u8, y: []const u8) ![]u8 {
    return std.mem.concat(a, u8, &.{ x, y });
}

pub fn handleName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, HANDLE_FACT, h);
}
pub fn keyName(a: Allocator, key: []const u8) ![]u8 {
    return concat(a, KEY_FACT, try std.fmt.allocPrint(a, "{x}", .{key}));
}
pub fn certificateName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, CERTIFICATE_FACT, h);
}
pub fn profileName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, PROFILE_FACT, h);
}

/// The latest fact under `name` (one backward step in the index), its record, or null; looked up
/// through the context `c` (a check's, a step's or a read's).
fn latest(c: anytype, name: []const u8) !?Value {
    var q = cbor.MapBuilder.init(c.a);
    try q.put("name", cbor.string(name));
    try q.put("latest", .{ .bool = true });
    const rows = try c.facts(q.value());
    if (rows != .array or rows.array.len == 0) return null;
    return rows.array[rows.array.len - 1].get("record");
}

// ---------------------------------------------------------------- answers

/// A read's or a step's answer: `{status, type, body}`, the body JSON.
pub fn jsonAnswer(a: Allocator, status: u16, v: Value) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.int(status));
    try m.put("type", cbor.string("application/json"));
    try m.put("body", .{ .bytes = try dagjson.encode(a, v) });
    return m.value();
}

/// `{error}` with a status (the manifest's 503, as before).
fn plainError(a: Allocator, status: u16, message: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("error", cbor.string(message));
    return jsonAnswer(a, status, m.value());
}

/// §5.3: an error answer.
fn resolutionError(a: Allocator, status: u16, code: []const u8, message: []const u8) !Value {
    var e = cbor.MapBuilder.init(a);
    try e.put("code", cbor.string(code));
    try e.put("message", cbor.string(message));
    var m = cbor.MapBuilder.init(a);
    try m.put("metanetHandles", cbor.string(HANDLES_VERSION));
    try m.put("error", e.value());
    return jsonAnswer(a, status, m.value());
}

/// A check's refusal.
pub const Refuse = struct { status: u16, code: []const u8, reason: []const u8 };

fn refuseOf(r: Refuse) sk.Verdict {
    return .{ .refuse = .{ .status = r.status, .code = r.code, .reason = r.reason } };
}

fn isPost(method: []const u8) bool {
    return eql(u8, method, "POST");
}

// ---------------------------------------------------------------- register

/// What a registration's body says, checked.
pub const Registration = struct { username: []const u8, key: []const u8, signature: []const u8 };

/// The body {username, identityKey, signature} → its parts (the key and the signature as bytes, the
/// username trimmed and lower-cased), or why not.
pub fn parseRegistration(a: Allocator, raw: []const u8) !union(enum) { ok: Registration, fail: Refuse } {
    const b = dagjson.decode(a, raw) catch return .{ .fail = .{ .status = 400, .code = "ERR_INVALID_REGISTRATION", .reason = "the body is not JSON" } };
    const want: Refuse = .{ .status = 400, .code = "ERR_INVALID_REGISTRATION", .reason = "want {username, identityKey, signature (hex)}" };
    if (b != .map) return .{ .fail = want };
    const username = try std.ascii.allocLowerString(a, std.mem.trim(u8, Value.str(b.get("username")) orelse "", " \t\r\n"));
    const key = Value.str(b.get("identityKey")) orelse return .{ .fail = want };
    const sig = Value.str(b.get("signature")) orelse return .{ .fail = want };
    if (!isIdentity(key) or !isHex(sig)) return .{ .fail = want };
    if (!isLabel(username)) return .{ .fail = .{ .status = 400, .code = "ERR_INVALID_REGISTRATION", .reason = "the username is a host name label: a-z, 0-9 and -, at most 63" } };
    return .{ .ok = .{ .username = username, .key = sk.unhex(a, key).?, .signature = sk.unhex(a, sig).? } };
}

/// What the registrant signs: `register <username>@<domain>`.
pub fn registerText(a: Allocator, username: []const u8, domain: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "register {s}@{s}", .{ username, domain });
}

/// Whether `signature` is the key's over `register <username>@<domain>`: [2, "skein register"], key
/// ID the username, counterparty anyone (the anyone ProtoWallet's verifySignature).
pub fn registrationSigned(a: Allocator, r: Registration, domain: []const u8) !bool {
    return anyoneSigned(a, r.key, .{ .security_level = 2, .name = REGISTER_PROTOCOL }, r.username, try registerText(a, r.username, domain), r.signature);
}

/// Whether `signature` is `key`'s, by its child for `protocol` and `key_id` with counterparty
/// anyone, over `data`: bsvz's anyone ProtoWallet, verifySignature (BRC-3, BRC-43 as go-sdk reads
/// them). A key that is no point, a protocol or key ID BRC-43 refuses, a DER std's reader refuses:
/// false.
fn anyoneSigned(a: Allocator, key: []const u8, protocol: bsvz.primitives.key_deriver.Protocol, key_id: []const u8, data: []const u8, signature: []const u8) !bool {
    const k = ec.PublicKey.fromSec1(key) catch return false;
    PW.anyone().verifySignature(a, .{ .protocol = protocol, .key_id = key_id, .counterparty = .{ .type_ = .other, .public_key = k }, .data = data, .signature = signature }) catch |e| return if (e == error.OutOfMemory) e else false;
    return true;
}

/// A compressed key in lower-case hex (its shape: 02 or 03, then 64 hex digits).
fn isIdentity(s: []const u8) bool {
    if (s.len != 66 or s[0] != '0' or (s[1] != '2' and s[1] != '3')) return false;
    for (s[2..]) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    return true;
}

/// The registration as `registrable` decides it, over the latest `onboard/key/<hex>` (`key_rec`) and
/// `onboard/handle/<h>` (`bind_rec`) facts — pure.
pub const RegDecision = union(enum) { ok: Registration, refused: Refuse };

pub fn registration(a: Allocator, method: []const u8, body: []const u8, sender: ?[]const u8, cfg: Config, key_rec: ?Value, bind_rec: ?Value) !RegDecision {
    if (!isPost(method)) return .{ .refused = .{ .status = 405, .code = "ERR_METHOD", .reason = "POST {username, identityKey, signature}" } };
    const caller = sender orelse return .{ .refused = .{ .status = 401, .code = "ERR_UNSIGNED", .reason = "registration needs a BRC-104 session: the registrant is its identity" } };
    const reg = switch (try parseRegistration(a, body)) {
        .ok => |r| r,
        .fail => |f| return .{ .refused = f },
    };
    if (!eql(u8, reg.key, caller)) return .{ .refused = .{ .status = 403, .code = "ERR_IDENTITY_MISMATCH", .reason = "identityKey is not the session's identity" } };
    if (!try registrationSigned(a, reg, cfg.domain))
        return .{ .refused = .{ .status = 401, .code = "ERR_REGISTRATION_SIGNATURE", .reason = try std.fmt.allocPrint(a, "the signature does not verify for that identity (it signs \"{s}\")", .{try registerText(a, reg.username, cfg.domain)}) } };
    if (isReserved(reg.username)) return .{ .refused = .{ .status = 409, .code = "ERR_HANDLE_RESERVED", .reason = try std.fmt.allocPrint(a, "username {s} is reserved", .{reg.username}) } };
    if (key_rec) |k| if (Value.str(k.get("handle"))) |held| if (!eql(u8, held, reg.username))
        return .{ .refused = .{ .status = 409, .code = "ERR_KEY_HAS_HANDLE", .reason = try std.fmt.allocPrint(a, "already registered as {s}", .{held}) } };
    if (bind_rec) |b| if (!eql(u8, Value.bytesOf(b.get("subject")) orelse "", reg.key))
        return .{ .refused = .{ .status = 409, .code = "ERR_HANDLE_TAKEN", .reason = try std.fmt.allocPrint(a, "username {s} is taken", .{reg.username}) } };
    if (bind_rec == null and cfg.messagebox == null)
        return .{ .refused = .{ .status = 503, .code = "ERR_NO_MESSAGEBOX", .reason = "no messagebox here: config.onboard.messagebox is not set" } };
    return .{ .ok = reg };
}

/// The username a registration body names, for its fact reads (null: not one; the decision says why).
fn usernameOf(a: Allocator, body: []const u8) !?Registration {
    return switch (try parseRegistration(a, body)) {
        .ok => |r| r,
        .fail => null,
    };
}

/// What `registrable` hands on (its decision, so `start` decides nothing again).
pub const Passed = struct { handle: []const u8, subject: [33]u8, messagebox: []const u8, new_key: bool };

/// `registrable`: the register row's check, over the latest key and handle facts (the commit's
/// conditions); its pass is its decision.
fn registrable(c: *sk.Check, in: sk.CheckInput) anyerror!sk.Verdict {
    const a = c.a;
    const cfg = try config(c);
    const sender: ?[]const u8 = if (in.sender) |*s| &s.key else null;
    var key_rec: ?Value = null;
    var bind_rec: ?Value = null;
    if (try usernameOf(a, in.body)) |r| {
        key_rec = try latest(c, try keyName(a, r.key));
        bind_rec = try latest(c, try handleName(a, r.username));
    }
    return switch (try registration(a, in.method, in.body, sender, cfg, key_rec, bind_rec)) {
        .ok => |r| .{ .pass = try sk.fields.toValue(a, Passed{
            .handle = r.username,
            .subject = r.key[0..33].*,
            .messagebox = messageboxFor(cfg, bind_rec) orelse "",
            .new_key = key_rec == null,
        }) },
        .refused => |r| refuseOf(r),
    };
}

/// The binding fact.
pub fn handleFact(a: Allocator, reg: Registration, domain: []const u8, messagebox: []const u8, serial: []const u8, when: i128) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try handleName(a, reg.username)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("domain", cbor.string(domain));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("messagebox", cbor.string(messagebox));
    try m.put("serialNumber", cbor.string(serial));
    try m.put("at", cbor.int(when));
    return m.value();
}

pub fn keyFact(a: Allocator, reg: Registration, when: i128) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try keyName(a, reg.key)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("at", cbor.int(when));
    return m.value();
}

/// The messagebox an issue is certified with: a held handle keeps its own; a new one the configured.
pub fn messageboxFor(cfg: Config, bind_rec: ?Value) ?[]const u8 {
    if (bind_rec) |b| if (Value.str(b.get("messagebox"))) |m| return m;
    return cfg.messagebox;
}

/// A registration's certificate: the resolver's copy (fields base64 of the plaintext) and the holder's
/// `{certificate, keyringForSubject}` (fields encrypted, the field keys encrypted for the subject),
/// both as a BRC-169 resolution carries a certificate: `{type, serialNumber, subject, certifier,
/// revocationOutpoint, fields, signature}`, the keys and the signature hex.
pub const Issued = struct { certificate: Value, holder: Value };

/// `register`'s fields: what `start` drew, for `finish`.
pub const Register = struct { issue: Issue, messagebox: []const u8, at: i64 };

/// The class `register`: the request's thread. `start` on the request, `finish` on the four key
/// operations' outcomes.
pub const register = sk.Class(Register, .{ .start = registerStart, .finish = registerFinish });

/// The first step: the draw, the binding and the key's fact, the four key operations launched.
fn registerStart(f: *Register, in: sk.Arrival, s: *sk.Step) anyerror!sk.Next {
    const a = s.a;
    const req = switch (in.kind) {
        .request => |r| r,
        else => return sk.report("register: a request row's class"),
    };
    if (req.passed.len < 1 or req.passed[0] == null) return sk.report("register: the check onboard.registrable handed on nothing");
    const p = try sk.fields.fromValue(Passed, a, req.passed[0].?);
    const identity = s.self.identity orelse return sk.report("register: no identity key (self.identity)");
    const cfg = try config(s);
    var b: [32 * 5]u8 = undefined;
    s.random(&b);
    f.* = .{
        .issue = .{ .handle = p.handle, .domain = cfg.domain, .subject = p.subject, .certifier = identity, .draw = drawOf(b) },
        .messagebox = p.messagebox,
        .at = in.at,
    };
    const reg = Registration{ .username = p.handle, .key = &f.issue.subject, .signature = "" };
    _ = try s.state(try handleFact(a, reg, cfg.domain, p.messagebox, try base64(a, &f.issue.draw.serial), in.at));
    if (p.new_key) _ = try s.state(try keyFact(a, reg, in.at));
    const u = try f.issue.unsigned(a);
    const qs = try keyRequests(&f.issue, &u);
    var ids: [4]sk.ThreadId = undefined;
    for (qs, &ids) |q, *id| id.* = try signer.launch(s, try signer.encode(a, q));
    return s.wait(&ids, "finish");
}

/// The four key operations (BRC-100 15, 15, 11, 11), in the order `finish` reads their outcomes:
/// createSignature [2, "certificate signature"], key ID the issue's, counterparty anyone, over each
/// copy's preimage digest; encrypt [2, "certificate field encryption"], key ID the field's name,
/// counterparty the subject, each field key.
pub fn keyRequests(iss: *const Issue, u: *const Issue.Unsigned) ![4]signer.Request {
    const sig: kd.Protocol = .{ .security_level = 2, .name = SIGNATURE_PROTOCOL };
    const enc: kd.Protocol = .{ .security_level = 2, .name = FIELD_PROTOCOL };
    const anyone: kd.Counterparty = .{ .type_ = .anyone, .public_key = null };
    const subject: kd.Counterparty = .{ .type_ = .other, .public_key = try ec.PublicKey.fromSec1(&iss.subject) };
    var d: [2][32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(u.plain_preimage, &d[0], .{});
    std.crypto.hash.sha2.Sha256.hash(u.holder_preimage, &d[1], .{});
    return .{
        wire.signDigest(sig, &u.key_id, anyone, d[0]),
        wire.signDigest(sig, &u.key_id, anyone, d[1]),
        wire.withData(.encrypt, enc, FIELD_NAMES[0], subject, &iss.draw.keys[0]),
        wire.withData(.encrypt, enc, FIELD_NAMES[1], subject, &iss.draw.keys[1]),
    };
}

/// The continuation: the four outcomes in order; both copies checked against the instance's key
/// (Issue.issued: bsvz Certificate.verify), the certificate stated, the holder's copy answered.
fn registerFinish(f: *Register, in: sk.Arrival, s: *sk.Step) anyerror!sk.Next {
    const a = s.a;
    const outs = switch (in.kind) {
        .continuation => |c| c.outcomes,
        else => return sk.report("register: finish runs on the four key operations' outcomes"),
    };
    const identity = s.self.identity orelse return sk.report("register: no identity key (self.identity)");
    if (!eql(u8, &identity, &f.issue.certifier)) return sk.report("register: the instance's identity is not the one the registration began with");
    const u = try f.issue.unsigned(a);
    const issued = switch (try f.issue.issued(a, u, try answersOf(a, outs))) {
        .ok => |x| x,
        .refused => |why| return sk.report(why),
    };
    const reg = Registration{ .username = f.issue.handle, .key = &f.issue.subject, .signature = "" };
    const fact = try certificateFact(a, reg, f.issue.domain, f.messagebox, try base64(a, &f.issue.draw.serial), issued, f.at);
    _ = try s.state(fact);
    return s.done(try registeredAnswer(a, fact));
}

/// The four key operations' answers: the two copies' signatures (the resolver's, the holder's), and
/// each field key encrypted for the subject (FIELD_NAMES order).
pub const Answers = struct { signatures: [2]bsvz.crypto.DerSignature, keyring: [2][]const u8 };

/// The four outcomes, in keyRequests' order, as answers; a failed one fails the thread with the
/// wallet's message.
pub fn answersOf(a: Allocator, outs: []const sk.Outcome) !Answers {
    if (outs.len != 4) return sk.report("register: want four outcomes");
    var ans: Answers = undefined;
    for (0..2) |i| ans.signatures[i] = wire.signatureOf(try keyBody(a, outs[i])) catch return sk.report("register: a signature answer is not a DER signature");
    for (0..2) |i| ans.keyring[i] = try keyBody(a, outs[2 + i]);
    return ans;
}

/// A key operation's answer bytes, or the thread fails with the wallet's message.
fn keyBody(a: Allocator, o: sk.Outcome) ![]const u8 {
    return switch (signer.outcome(o)) {
        .ok => |x| x.body,
        .failed => |m| sk.report(try std.fmt.allocPrint(a, "register: a key operation failed: {s}", .{m})),
    };
}

// ---------------------------------------------------------------- issuing (BRC-52, as the instance)

/// The four key operations' purposes (the names onboard is approved for: `2/<protocol>`).
pub const SIGNATURE_PROTOCOL = "certificate signature";
pub const FIELD_PROTOCOL = "certificate field encryption";
/// The certificate's fields, in their serialised order (by name); the draw's keys and IVs follow it.
pub const FIELD_NAMES = [2][]const u8{ "domain", "handle" };

/// What a registration draws from its first step's randomness (the kernel's, repeatable from the
/// log): the serial number, and for each field its key and IV. Carried in the thread's fields to
/// `finish`, never drawn again.
pub const Draw = struct { serial: [32]u8, keys: [2][32]u8, ivs: [2][32]u8 };

pub fn drawOf(b: [32 * 5]u8) Draw {
    return .{ .serial = b[0..32].*, .keys = .{ b[32..64].*, b[64..96].* }, .ivs = .{ b[96..128].*, b[128..160].* } };
}

/// One certificate to issue: the handle and domain, the subject, the certifier (the instance's
/// identity key) and the draw.
pub const Issue = struct {
    handle: []const u8,
    domain: []const u8,
    subject: [33]u8,
    certifier: [33]u8,
    draw: Draw,

    /// The plaintexts, in FIELD_NAMES order.
    fn plaintexts(self: Issue) [2][]const u8 {
        return .{ self.domain, self.handle };
    }

    /// The resolver's copy's fields: base64 of each plaintext.
    pub fn plainFields(self: Issue, a: Allocator) ![]certs.Field {
        const fs = try a.alloc(certs.Field, 2);
        for (FIELD_NAMES, self.plaintexts(), 0..) |name, text, i| fs[i] = .{ .name = name, .value = try base64(a, text) };
        return fs;
    }

    /// The holder's copy's fields: base64 of each plaintext encrypted with its field key and IV.
    pub fn holderFields(self: Issue, a: Allocator) ![]certs.Field {
        const fs = try a.alloc(certs.Field, 2);
        for (FIELD_NAMES, self.plaintexts(), 0..) |name, text, i|
            fs[i] = .{ .name = name, .value = try base64(a, try certs.encryptField(a, self.draw.keys[i], self.draw.ivs[i], text)) };
        return fs;
    }

    pub fn certificate(self: Issue, fields: []const certs.Field, signature: ?[]const u8) certs.Certificate {
        return .{ .type_ = handleType(), .serial_number = self.draw.serial, .subject = self.subject, .certifier = self.certifier, .fields = fields, .signature = signature };
    }

    pub const Unsigned = struct {
        plain: []const certs.Field,
        holder: []const certs.Field,
        key_id: [certs.signature_key_id_len]u8,
        plain_preimage: []const u8,
        holder_preimage: []const u8,
    };

    /// Both copies unsigned: their fields, the signature key ID and what the certifier signs.
    pub fn unsigned(self: Issue, a: Allocator) !Unsigned {
        const plain = try self.plainFields(a);
        const holder = try self.holderFields(a);
        var u = Unsigned{ .plain = plain, .holder = holder, .key_id = undefined, .plain_preimage = undefined, .holder_preimage = undefined };
        _ = self.certificate(plain, null).signatureKeyId(&u.key_id);
        u.plain_preimage = try self.certificate(plain, null).toBinaryAlloc(a, false);
        u.holder_preimage = try self.certificate(holder, null).toBinaryAlloc(a, false);
        return u;
    }

    /// Both copies from the four answers, each checked against the certifier (the instance's
    /// identity key) as anyone checks a certificate (bsvz's Certificate.verify): refused when one
    /// does not verify.
    pub fn issued(self: Issue, a: Allocator, u: Unsigned, ans: Answers) !union(enum) { ok: Issued, refused: []const u8 } {
        const plain = self.certificate(u.plain, ans.signatures[0].asSlice());
        const held = self.certificate(u.holder, ans.signatures[1].asSlice());
        for ([_]certs.Certificate{ plain, held }, 0..) |c, i| if (!try c.verify(a))
            return .{ .refused = try std.fmt.allocPrint(a, "register: the {s} copy's signature does not verify against the instance's key", .{if (i == 0) "resolver's" else "holder's"}) };
        var ring = cbor.MapBuilder.init(a);
        for (FIELD_NAMES, ans.keyring) |name, k| try ring.put(name, cbor.string(try base64(a, k)));
        var holder = cbor.MapBuilder.init(a);
        try holder.put("certificate", try certValue(a, held));
        try holder.put("keyringForSubject", ring.value());
        return .{ .ok = .{ .certificate = try certValue(a, plain), .holder = holder.value() } };
    }
};

/// The handle certificate type's 32 bytes (HANDLE_TYPE).
pub fn handleType() [32]u8 {
    var t: [32]u8 = undefined;
    b64.Decoder.decode(&t, HANDLE_TYPE) catch unreachable;
    return t;
}

/// A certificate as a BRC-169 resolution carries it: {type, serialNumber, subject, certifier,
/// revocationOutpoint, fields, signature}, the keys and the signature hex.
pub fn certValue(a: Allocator, c: certs.Certificate) !Value {
    var fs = cbor.MapBuilder.init(a);
    for (c.fields) |f| try fs.put(f.name, cbor.string(f.value));
    var m = cbor.MapBuilder.init(a);
    try m.put("type", cbor.string(HANDLE_TYPE));
    try m.put("serialNumber", cbor.string(try base64(a, &c.serial_number)));
    try m.put("subject", cbor.string(try std.fmt.allocPrint(a, "{x}", .{c.subject[0..]})));
    try m.put("certifier", cbor.string(try std.fmt.allocPrint(a, "{x}", .{c.certifier[0..]})));
    try m.put("revocationOutpoint", cbor.string(NO_REVOCATION));
    try m.put("fields", fs.value());
    try m.put("signature", cbor.string(try std.fmt.allocPrint(a, "{x}", .{c.signature orelse ""})));
    return m.value();
}

/// The certificate fact: the issue's handle fact (`handleFact`) carries the same `serialNumber`.
pub fn certificateFact(a: Allocator, reg: Registration, domain: []const u8, messagebox: []const u8, serial: []const u8, issued: Issued, when: i128) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try certificateName(a, reg.username)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("domain", cbor.string(domain));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("messagebox", cbor.string(messagebox));
    try m.put("serialNumber", cbor.string(serial));
    try m.put("certificate", issued.certificate);
    try m.put("holder", issued.holder);
    try m.put("at", cbor.int(when));
    return m.value();
}

/// The registration's answer (the page's contract): the holder's copy and its keyring.
pub fn registeredAnswer(a: Allocator, c: Value) !Value {
    const holder: Value = c.get("holder") orelse .null;
    var m = cbor.MapBuilder.init(a);
    try m.put("handle", c.get("handle"));
    try m.put("domain", c.get("domain"));
    try m.put("identityKey", cbor.string(try std.fmt.allocPrint(a, "{x}", .{Value.bytesOf(c.get("subject")) orelse ""})));
    try m.put("messagebox", c.get("messagebox"));
    try m.put("certificate", holder.get("certificate"));
    try m.put("keyringForSubject", holder.get("keyringForSubject"));
    return jsonAnswer(a, 200, m.value());
}

// ---------------------------------------------------------------- the profile

/// A signed profile record checked: the holder's signature over the DAG-CBOR bytes, a map whose
/// `domain` is ours, `name` text, `avatar` 36 bytes.
pub fn checkProfile(a: Allocator, subject: []const u8, bytes: []const u8, signature: []const u8, domain: []const u8) !?[]const u8 {
    if (!try anyoneSigned(a, subject, .{ .security_level = 1, .name = PROFILE_PROTOCOL }, PROFILE_KEY_ID, bytes, signature)) return "the signature does not verify for the handle's key";
    const p = cbor.decode(a, bytes) catch return "the record is not DAG-CBOR";
    if (p != .map) return "the record is not a map";
    if (!eql(u8, Value.str(p.get("domain")) orelse "", domain)) return try std.fmt.allocPrint(a, "the record's domain is not {s}", .{domain});
    if (p.get("name")) |n| if (n != .string) return "name: not text";
    if (p.get("avatar")) |v| if (v != .bytes or v.bytes.len != 36) return "avatar: not a 36-byte outpoint";
    return null;
}

pub const Profile = struct { handle: []const u8, subject: []const u8, bytes: []const u8, signature: []const u8 };

/// A profile body {handle, record (base64), signature (hex)} read: the handle lower-cased, the
/// record's bytes and the DER signature; null when it is not that shape.
pub const ProfileBody = struct { handle: []const u8, bytes: []const u8, signature: []const u8 };

pub fn parseProfile(a: Allocator, body: []const u8) !?ProfileBody {
    const b = dagjson.decode(a, body) catch return null;
    if (b != .map) return null;
    const handle = try std.ascii.allocLowerString(a, Value.str(b.get("handle")) orelse "");
    const bytes = unbase64(a, Value.str(b.get("record")) orelse "") orelse return null;
    const sig = Value.str(b.get("signature")) orelse "";
    if (!isHex(sig) or bytes.len == 0) return null;
    return .{ .handle = handle, .bytes = bytes, .signature = sk.unhex(a, sig).? };
}

/// The handle a profile body names (lower-cased), or null.
fn profileHandle(a: Allocator, body: []const u8) !?[]const u8 {
    const b = dagjson.decode(a, body) catch return null;
    if (b != .map) return null;
    const h = try std.ascii.allocLowerString(a, Value.str(b.get("handle")) orelse "");
    return if (isLabel(h)) h else null;
}

/// The profile request as `profilable` decides it (pure), over the handle's latest binding.
pub const ProfileDecision = union(enum) { ok: Profile, refused: Refuse };

pub fn profileDecision(a: Allocator, method: []const u8, body: []const u8, cfg: Config, bind_rec: ?Value) !ProfileDecision {
    if (!isPost(method)) return .{ .refused = .{ .status = 405, .code = "ERR_METHOD", .reason = "POST {handle, record, signature}" } };
    _ = dagjson.decode(a, body) catch return .{ .refused = .{ .status = 400, .code = "ERR_INVALID_PROFILE", .reason = "the body is not JSON" } };
    const pb = (try parseProfile(a, body)) orelse return .{ .refused = .{ .status = 400, .code = "ERR_INVALID_PROFILE", .reason = "want {handle, record (base64), signature (hex)}" } };
    const bind = bind_rec orelse return .{ .refused = .{ .status = 404, .code = "ERR_NO_HANDLE", .reason = try std.fmt.allocPrint(a, "no handle {s}@{s} here", .{ pb.handle, cfg.domain }) } };
    const subject = Value.bytesOf(bind.get("subject")) orelse "";
    if (try checkProfile(a, subject, pb.bytes, pb.signature, cfg.domain)) |why|
        return .{ .refused = .{ .status = if (std.mem.startsWith(u8, why, "the signature")) 401 else 400, .code = if (std.mem.startsWith(u8, why, "the signature")) "ERR_PROFILE_SIGNATURE" else "ERR_INVALID_PROFILE", .reason = why } };
    return .{ .ok = .{ .handle = pb.handle, .subject = subject, .bytes = pb.bytes, .signature = pb.signature } };
}

/// What `profilable` hands on: what it looked up and decided (the handle, the binding's subject);
/// the record and its signature the class reads from its own request's body.
pub const ProfilePassed = struct { handle: []const u8, subject: []const u8 };

/// `profilable`: the profile row's check, over the handle's latest binding (the commit's condition).
fn profilable(c: *sk.Check, in: sk.CheckInput) anyerror!sk.Verdict {
    const a = c.a;
    const bind: ?Value = if (try profileHandle(a, in.body)) |h| try latest(c, try handleName(a, h)) else null;
    return switch (try profileDecision(a, in.method, in.body, try config(c), bind)) {
        .ok => |p| .{ .pass = try sk.fields.toValue(a, ProfilePassed{ .handle = p.handle, .subject = p.subject }) },
        .refused => |r| refuseOf(r),
    };
}

pub fn profileFact(a: Allocator, p: Profile, when: i128) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try profileName(a, p.handle)));
    try m.put("handle", cbor.string(p.handle));
    try m.put("subject", .{ .bytes = p.subject });
    try m.put("profile", .{ .bytes = p.bytes });
    try m.put("signature", .{ .bytes = p.signature });
    try m.put("at", cbor.int(when));
    return m.value();
}

/// A profile's thread holds no fields: it is done in its one step.
pub const None = struct {};

/// The class `profile`: its one method `start` states the profile `profilable` passed, its record
/// and signature read from the request's body, and answers.
pub const profile = sk.Class(None, .{ .start = profileStart });

fn profileStart(_: *None, in: sk.Arrival, s: *sk.Step) anyerror!sk.Next {
    const a = s.a;
    const req = switch (in.kind) {
        .request => |r| r,
        else => return sk.report("profile: a request row's class"),
    };
    if (req.passed.len < 1 or req.passed[0] == null) return sk.report("profile: the check onboard.profilable handed on nothing");
    const p = try sk.fields.fromValue(ProfilePassed, a, req.passed[0].?);
    const pb = (try parseProfile(a, req.body)) orelse return sk.report("profile: the body is not the shape the check passed");
    const cfg = try config(s);
    const f = try profileFact(a, .{ .handle = p.handle, .subject = p.subject, .bytes = pb.bytes, .signature = pb.signature }, in.at);
    _ = try s.state(f);
    var out = cbor.MapBuilder.init(a);
    try out.put("handle", cbor.string(p.handle));
    try putProfileFields(a, &out, f, p.subject, cfg);
    return s.done(try jsonAnswer(a, 200, out.value()));
}

/// The fields a resolution and a search result carry for the handle's profile (skein #104): the
/// signed record as served, and §5.6's hints derived from it. Only a profile of the binding's subject.
pub fn putProfileFields(a: Allocator, m: *cbor.MapBuilder, p: Value, subject: []const u8, cfg: Config) !void {
    if (!eql(u8, Value.bytesOf(p.get("subject")) orelse "", subject)) return;
    const bytes = Value.bytesOf(p.get("profile")) orelse return;
    const v = cbor.decode(a, bytes) catch return;
    var s = cbor.MapBuilder.init(a);
    try s.put("record", cbor.string(try base64(a, bytes)));
    try s.put("signature", cbor.string(try std.fmt.allocPrint(a, "{x}", .{Value.bytesOf(p.get("signature")) orelse ""})));
    const pid = try a.alloc(Value, 2);
    pid[0] = cbor.int(1);
    pid[1] = cbor.string(PROFILE_PROTOCOL);
    try s.put("protocolID", .{ .array = pid });
    try s.put("keyID", cbor.string(PROFILE_KEY_ID));
    try m.put("profile", s.value());
    if (Value.str(v.get("name"))) |n| if (n.len > 0) try m.put("displayName", cbor.string(n));
    if (Value.bytesOf(v.get("avatar"))) |av| if (cfg.ordfs.len > 0) if (try outpointText(a, av)) |o|
        try m.put("avatarURL", cbor.string(try std.fmt.allocPrint(a, "{s}/{s}", .{ cfg.ordfs, o })));
}

// ---------------------------------------------------------------- resolve

/// A `handle` query as §5.2 has it: `[@]handle[+tag][@domain]`, any case → (handle, domain).
pub fn parseHandle(a: Allocator, q: []const u8, own: []const u8) !struct { handle: []const u8, domain: []const u8 } {
    const s = if (q.len > 0 and q[0] == '@') q[1..] else q;
    const at_ = std.mem.indexOfScalar(u8, s, '@');
    const h0 = s[0 .. at_ orelse s.len];
    const d = if (at_) |i| s[i + 1 ..] else own;
    const h = h0[0 .. std.mem.indexOfScalar(u8, h0, '+') orelse h0.len];
    return .{ .handle = try std.ascii.allocLowerString(a, h), .domain = try std.ascii.allocLowerString(a, d) };
}

/// The resolution (pure) of `handle`@`domain` from its latest binding, certificate and profile.
pub fn resolution(a: Allocator, cfg: Config, handle: []const u8, domain: []const u8, bind: ?Value, cert: ?Value, prof: ?Value) !Value {
    const missing = try std.fmt.allocPrint(a, "no handle {s}@{s} here", .{ handle, domain });
    if (handle.len == 0) return resolutionError(a, 400, "malformed-handle", "want ?handle=<handle>");
    if (!eql(u8, domain, cfg.domain)) return resolutionError(a, 404, "handle-not-found", missing);
    const b = bind orelse return resolutionError(a, 404, "handle-not-found", missing);
    const subject = Value.bytesOf(b.get("subject")) orelse "";
    const c = cert orelse return resolutionError(a, 503, "unavailable", try std.fmt.allocPrint(a, "{s}@{s} is registered and its certificate is not issued yet", .{ handle, domain }));
    var m = cbor.MapBuilder.init(a);
    try m.put("metanetHandles", cbor.string(HANDLES_VERSION));
    try m.put("handle", cbor.string(handle));
    try m.put("domain", cbor.string(domain));
    try m.put("identityKey", cbor.string(try std.fmt.allocPrint(a, "{x}", .{subject})));
    try m.put("certificate", c.get("certificate"));
    try m.put("messagebox", b.get("messagebox"));
    try m.put("ttl", cbor.int(RESOLUTION_TTL));
    try m.put("revoked", .{ .bool = false });
    if (prof) |p| try putProfileFields(a, &m, p, subject, cfg);
    return jsonAnswer(a, 200, m.value());
}

fn resolveRead(r: *sk.Read, req: sk.Request) anyerror!Value {
    const a = r.a;
    const cfg = try config(r);
    const q = (try queryParam(a, req.query, "handle")) orelse "";
    const p = try parseHandle(a, q, cfg.domain);
    if (p.handle.len == 0 or !isLabel(p.handle) or !eql(u8, p.domain, cfg.domain)) return resolution(a, cfg, p.handle, p.domain, null, null, null);
    return resolution(a, cfg, p.handle, p.domain, try latest(r, try handleName(a, p.handle)), try latest(r, try certificateName(a, p.handle)), try latest(r, try profileName(a, p.handle)));
}

// ---------------------------------------------------------------- search

/// A search's `q` as a handle prefix (trimmed, lower-cased), or null when it cannot begin a handle.
pub fn searchPrefix(a: Allocator, q: []const u8) !?[]const u8 {
    const s = try std.ascii.allocLowerString(a, std.mem.trim(u8, q, " \t"));
    for (s) |c| if (!(std.ascii.isLower(c) or std.ascii.isDigit(c) or c == '-')) return null;
    return s;
}

pub fn searchLimit(query: []const u8, a: Allocator) !usize {
    const lim = std.fmt.parseInt(i64, (try queryParam(a, query, "limit")) orelse "", 10) catch SEARCH_DEFAULT;
    return @intCast(@min(SEARCH_MAX, if (lim >= 1) lim else SEARCH_DEFAULT));
}

fn byHandle(_: void, x: Value, y: Value) bool {
    return std.mem.order(u8, Value.str(x.get("handle")) orelse "", Value.str(y.get("handle")) orelse "") == .lt;
}

/// The latest binding records of a prefix read, at our domain, sorted by handle, the first `n`; and
/// whether more matched.
pub fn pickResults(a: Allocator, rows: Value, domain: []const u8, n: usize) !struct { picked: []Value, truncated: bool } {
    var recs: std.ArrayList(Value) = .empty;
    if (rows == .array) for (rows.array) |r| {
        const rec = r.get("record") orelse continue;
        if (!eql(u8, Value.str(rec.get("domain")) orelse "", domain)) continue;
        if (Value.str(rec.get("handle")) == null or Value.bytesOf(rec.get("subject")) == null) continue;
        try recs.append(a, rec);
    };
    std.mem.sort(Value, recs.items, {}, byHandle);
    if (recs.items.len > n) return .{ .picked = recs.items[0..n], .truncated = true };
    return .{ .picked = recs.items, .truncated = false };
}

fn searchRead(r: *sk.Read, req: sk.Request) anyerror!Value {
    const a = r.a;
    const cfg = try config(r);
    const query = req.query;
    const n = try searchLimit(query, a);
    var results: std.ArrayList(Value) = .empty;
    var truncated = false;
    if (try searchPrefix(a, (try queryParam(a, query, "q")) orelse "")) |prefix| {
        var q = cbor.MapBuilder.init(a);
        try q.put("prefix", cbor.string(try handleName(a, prefix)));
        try q.put("latest", .{ .bool = true });
        const pick = try pickResults(a, try r.facts(q.value()), cfg.domain, n);
        truncated = pick.truncated;
        for (pick.picked) |rec| {
            const h = Value.str(rec.get("handle")).?;
            const subject = Value.bytesOf(rec.get("subject")).?;
            var m = cbor.MapBuilder.init(a);
            try m.put("handle", cbor.string(h));
            try m.put("identityKey", cbor.string(try std.fmt.allocPrint(a, "{x}", .{subject})));
            if (try latest(r, try profileName(a, h))) |p| try putProfileFields(a, &m, p, subject, cfg);
            try results.append(a, m.value());
        }
    }
    var out = cbor.MapBuilder.init(a);
    try out.put("metanetHandles", cbor.string(HANDLES_VERSION));
    try out.put("results", .{ .array = results.items });
    try out.put("truncated", .{ .bool = truncated });
    return jsonAnswer(a, 200, out.value());
}

// ---------------------------------------------------------------- the manifest

/// §5.1 (pure): the trust anchor — the instance's own key, the certificates' certifier — and the
/// endpoints.
pub fn manifestAnswer(a: Allocator, cfg: Config, identity: ?[]const u8) !Value {
    const certifier = identity orelse return plainError(a, 503, "no identity key in the input (self.identity)");
    var t = cbor.MapBuilder.init(a);
    try t.put("name", cbor.optStr(cfg.name));
    try t.put("note", cbor.optStr(cfg.note));
    try t.put("icon", cbor.optStr(cfg.icon));
    try t.put("publicKey", cbor.string(try std.fmt.allocPrint(a, "{x}", .{certifier})));
    var h = cbor.MapBuilder.init(a);
    try h.put("version", cbor.string(HANDLES_VERSION));
    try h.put("resolve", cbor.string(try concat(a, cfg.origin, RESOLVE_PATH)));
    try h.put("search", cbor.string(try concat(a, cfg.origin, SEARCH_PATH)));
    var mt = cbor.MapBuilder.init(a);
    try mt.put("trust", t.value());
    try mt.put("handles", h.value());
    var m = cbor.MapBuilder.init(a);
    try m.put("metanet", mt.value());
    return jsonAnswer(a, 200, m.value());
}

fn manifestRead(r: *sk.Read, _: sk.Request) anyerror!Value {
    return manifestAnswer(r.a, try config(r), if (r.self.identity) |*k| k else null);
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

fn kv(a: Allocator, es: []const cbor.Entry) !Value {
    return .{ .map = try a.dupe(cbor.Entry, es) };
}

// A registration signed by @bsv/sdk's ProtoWallet (key 0x11…11): createSignature
// {protocolID: [2, "skein register"], keyID: "dave", counterparty: "anyone"} over "register dave@skein.nexus".
const vector_key = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
const vector_sig = "304402200a82728a4f38ed26e2cf8bda5503ad0b4ca90bbae6dce612031f8929f7fc905402202ed3ba1742934ed23cb232ff907e667040ea77b171f0b8e0fe3eb814bf0622a5";
const other_key = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

fn daveBody(a: Allocator) ![]u8 {
    return std.fmt.allocPrint(a, "{{\"username\":\" Dave \",\"identityKey\":\"{s}\",\"signature\":\"{s}\"}}", .{ vector_key, vector_sig });
}

fn nexus(a: Allocator) !Config {
    return configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"skein.nexus\",\"messagebox\":\"https://accounts.skein.nexus/messagebox\"}}}"));
}

test "names, and the draw" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = sk.unhex(a, vector_key).?;
    try testing.expectEqualStrings("onboard/handle/dave", try handleName(a, "dave"));
    try testing.expectEqualStrings("onboard/key/" ++ vector_key, try keyName(a, k));
    try testing.expectEqualStrings("onboard/certificate/dave", try certificateName(a, "dave"));
    try testing.expectEqualStrings("onboard/profile/dave", try profileName(a, "dave"));
    var b: [160]u8 = undefined;
    for (&b, 0..) |*x, i| x.* = @intCast(i);
    const d = drawOf(b);
    try testing.expectEqualSlices(u8, b[0..32], &d.serial);
    try testing.expectEqualSlices(u8, b[32..64], &d.keys[0]);
    try testing.expectEqualSlices(u8, b[64..96], &d.keys[1]);
    try testing.expectEqualSlices(u8, b[96..128], &d.ivs[0]);
    try testing.expectEqualSlices(u8, b[128..160], &d.ivs[1]);
    const s = try base64(a, &d.serial);
    try testing.expectEqual(@as(usize, 44), s.len);
    try testing.expectEqualSlices(u8, &d.serial, unbase64(a, s).?);
    try testing.expectEqualStrings(HANDLE_TYPE, try base64(a, &handleType()));
}

test "a registration: its body, and the signature over register <name>@<domain>" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = (try parseRegistration(a, try daveBody(a))).ok;
    try testing.expectEqualStrings("dave", r.username);
    try testing.expect(try registrationSigned(a, r, "skein.nexus"));
    try testing.expect(!try registrationSigned(a, r, "id.skein.nexus"));
    try testing.expect(!try registrationSigned(a, .{ .username = "dave2", .key = r.key, .signature = r.signature }, "skein.nexus"));
    try testing.expectEqualStrings("the body is not JSON", (try parseRegistration(a, "{")).fail.reason);
    try testing.expectEqualStrings("want {username, identityKey, signature (hex)}", (try parseRegistration(a, "{\"username\":\"dave\",\"identityKey\":\"02\",\"signature\":\"00\"}")).fail.reason);
    const dotted = try std.fmt.allocPrint(a, "{{\"username\":\"e.ve\",\"identityKey\":\"{s}\",\"signature\":\"00\"}}", .{vector_key});
    try testing.expectEqual(@as(u16, 400), (try parseRegistration(a, dotted)).fail.status);
}

test "registrable: each refusal, and a pass for a new handle and for the key's own" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = try nexus(a);
    const k = sk.unhex(a, vector_key).?;
    const other = sk.unhex(a, other_key).?;
    const x = try daveBody(a);
    try testing.expectEqualStrings("dave", (try registration(a, "POST", x, k, cfg, null, null)).ok.username);
    // The key's own handle again (a re-issue) passes.
    const mine = try kv(a, &.{ .{ .key = "subject", .value = .{ .bytes = k } }, .{ .key = "messagebox", .value = cbor.string("https://old/messagebox") } });
    const held = try kv(a, &.{.{ .key = "handle", .value = cbor.string("dave") }});
    try testing.expect((try registration(a, "POST", x, k, cfg, held, mine)) == .ok);
    const R = struct {
        fn code(r: anytype) []const u8 {
            return r.refused.code;
        }
    };
    try testing.expectEqualStrings("ERR_METHOD", R.code(try registration(a, "GET", "", k, cfg, null, null)));
    try testing.expectEqualStrings("ERR_UNSIGNED", R.code(try registration(a, "POST", x, null, cfg, null, null)));
    try testing.expectEqualStrings("ERR_INVALID_REGISTRATION", R.code(try registration(a, "POST", "{", k, cfg, null, null)));
    try testing.expectEqualStrings("ERR_IDENTITY_MISMATCH", R.code(try registration(a, "POST", x, other, cfg, null, null)));
    const lh = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"localhost\",\"messagebox\":\"m\"}}}"));
    const bad = try registration(a, "POST", x, k, lh, null, null);
    try testing.expectEqual(@as(u16, 401), bad.refused.status);
    try testing.expectEqualStrings("ERR_REGISTRATION_SIGNATURE", bad.refused.code);
    const another = try kv(a, &.{.{ .key = "handle", .value = cbor.string("bob") }});
    const r1 = try registration(a, "POST", x, k, cfg, another, null);
    try testing.expectEqualStrings("ERR_KEY_HAS_HANDLE", r1.refused.code);
    try testing.expectEqualStrings("already registered as bob", r1.refused.reason);
    const taken = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = other } }});
    const r2 = try registration(a, "POST", x, k, cfg, null, taken);
    try testing.expectEqual(@as(u16, 409), r2.refused.status);
    try testing.expectEqualStrings("username dave is taken", r2.refused.reason);
    const nomb = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"skein.nexus\"}}}"));
    try testing.expectEqualStrings("ERR_NO_MESSAGEBOX", R.code(try registration(a, "POST", x, k, nomb, null, null)));
    // A held handle needs no configured messagebox: it keeps its own.
    try testing.expect((try registration(a, "POST", x, k, nomb, held, mine)) == .ok);
    try testing.expectEqualStrings("https://old/messagebox", messageboxFor(nomb, mine).?);
    try testing.expectEqualStrings("https://accounts.skein.nexus/messagebox", messageboxFor(cfg, null).?);
}

test "reserved names, labels, handle queries" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expect(isLabel("dave") and isLabel("a-1"));
    try testing.expect(!isLabel("-a") and !isLabel("e.ve") and !isLabel("Dave") and !isLabel(""));
    try testing.expect(isReserved("id") and isReserved("host") and !isReserved("dave"));
    const p = try parseHandle(a, (try queryParam(a, "?handle=%40David%2Btag%40Skein.Nexus", "handle")).?, "skein.nexus");
    try testing.expectEqualStrings("david", p.handle);
    try testing.expectEqualStrings("skein.nexus", p.domain);
    const bare = try parseHandle(a, (try queryParam(a, "handle=dave&x=1", "handle")).?, "localhost");
    try testing.expectEqualStrings("localhost", bare.domain);
    try testing.expect((try queryParam(a, "?q=x", "handle")) == null);
    try testing.expectEqualStrings("dave d", (try queryParam(a, "?q=dave+d", "q")).?);
}

test "the register facts and the answer" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const reg = (try parseRegistration(a, try daveBody(a))).ok;
    const serial = try base64(a, &([_]u8{7} ** 32));
    const h = try handleFact(a, reg, "skein.nexus", "https://m", serial, 5);
    try testing.expect(h.get("request") == null);
    try testing.expectEqualStrings("onboard/handle/dave", Value.str(h.get("event")).?);
    try testing.expectEqualSlices(u8, reg.key, Value.bytesOf(h.get("subject")).?);
    try testing.expectEqualStrings(serial, Value.str(h.get("serialNumber")).?);
    const kf = try keyFact(a, reg, 5);
    try testing.expect(kf.get("request") == null);
    try testing.expectEqualStrings("onboard/key/" ++ vector_key, Value.str(kf.get("event")).?);
    // The certificate fact, and the registration's answer from it: the holder's copy and keyring.
    const plain = try kv(a, &.{.{ .key = "serialNumber", .value = cbor.string(serial) }});
    const held = try kv(a, &.{.{ .key = "fields", .value = try kv(a, &.{.{ .key = "handle", .value = cbor.string("Y2lwaGVy") }}) }});
    const ring = try kv(a, &.{ .{ .key = "handle", .value = cbor.string("a2V5") }, .{ .key = "domain", .value = cbor.string("a2V5") } });
    const holder = try kv(a, &.{ .{ .key = "certificate", .value = held }, .{ .key = "keyringForSubject", .value = ring } });
    const fact = try certificateFact(a, reg, "skein.nexus", "https://m", serial, .{ .certificate = plain, .holder = holder }, 9);
    try testing.expectEqualStrings("onboard/certificate/dave", Value.str(fact.get("event")).?);
    try testing.expectEqualStrings("https://m", Value.str(fact.get("messagebox")).?);
    // The certificate fact and the issue's handle fact share the serial number (no binding hash).
    try testing.expectEqualStrings(Value.str(h.get("serialNumber")).?, Value.str(fact.get("serialNumber")).?);
    try testing.expect(fact.get("binding") == null);
    try testing.expect(fact.get("issue") == null);
    try testing.expect(fact.get("request") == null);
    const ans = try registeredAnswer(a, fact);
    const j = try dagjson.decode(a, Value.bytesOf(ans.get("body")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("identityKey")).?);
    try testing.expectEqualStrings("Y2lwaGVy", Value.str(j.get("certificate").?.get("fields").?.get("handle")).?);
    try testing.expectEqualStrings("a2V5", Value.str(j.get("keyringForSubject").?.get("domain")).?);
    // resolve answers the resolver's copy.
    const res = try resolution(a, try nexus(a), "dave", "skein.nexus", h, fact, null);
    const rj = try dagjson.decode(a, Value.bytesOf(res.get("body")).?);
    try testing.expectEqualStrings(serial, Value.str(rj.get("certificate").?.get("serialNumber")).?);
}

test "the profile: its signature and shape, an avatar's URL, the decision" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // {domain: "skein.nexus"} by @1sat/utils encodeProfile, signed by the vector key under [1, "metanet handles profile"], key ID "1".
    const rec = sk.unhex(a, "a166646f6d61696e6b736b65696e2e6e65787573").?;
    const sig = "30450221008dd027bec5e5ff5756cc3395ea7a5056fe989642c3c9654e265d9621574bcc7502205ef65a0022777ce36a881d4309d29bd367526db5d6e30057fb26d1b3038474c2";
    const key = sk.unhex(a, vector_key).?;
    try testing.expect(try checkProfile(a, key, rec, sk.unhex(a, sig).?, "skein.nexus") == null);
    try testing.expectEqualStrings("the record's domain is not localhost", (try checkProfile(a, key, rec, sk.unhex(a, sig).?, "localhost")).?);
    var op: [36]u8 = undefined;
    for (0..32) |i| op[i] = 0xab;
    op[0] = 0x01;
    std.mem.writeInt(u32, op[32..36], 7, .little);
    try testing.expectEqualStrings("ababababababababababababababababababababababababababababababab01_7", (try outpointText(a, &op)).?);

    const cfg = try nexus(a);
    const body = try std.fmt.allocPrint(a, "{{\"handle\":\"Dave\",\"record\":\"{s}\",\"signature\":\"{s}\"}}", .{ try base64(a, rec), sig });
    const bind = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = key } }});
    const p = (try profileDecision(a, "POST", body, cfg, bind)).ok;
    try testing.expectEqualStrings("dave", p.handle);
    try testing.expectEqualStrings("ERR_NO_HANDLE", (try profileDecision(a, "POST", body, cfg, null)).refused.code);
    const other = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = sk.unhex(a, other_key).? } }});
    try testing.expectEqual(@as(u16, 401), (try profileDecision(a, "POST", body, cfg, other)).refused.status);
    try testing.expectEqualStrings("ERR_INVALID_PROFILE", (try profileDecision(a, "POST", "{\"handle\":\"dave\"}", cfg, bind)).refused.code);
    try testing.expectEqualStrings("ERR_METHOD", (try profileDecision(a, "GET", body, cfg, bind)).refused.code);
    // The body as the class reads it again: the same record and signature the check verified.
    const pb = (try parseProfile(a, body)).?;
    try testing.expectEqualSlices(u8, p.bytes, pb.bytes);
    try testing.expectEqualSlices(u8, p.signature, pb.signature);
    const f = try profileFact(a, p, 1);
    try testing.expect(f.get("request") == null);
    try testing.expectEqualStrings("onboard/profile/dave", Value.str(f.get("event")).?);
    var m = cbor.MapBuilder.init(a);
    try putProfileFields(a, &m, f, key, cfg);
    try testing.expect(m.value().get("profile") != null);
    // A profile of another subject is not served.
    var n = cbor.MapBuilder.init(a);
    try putProfileFields(a, &n, f, sk.unhex(a, other_key).?, cfg);
    try testing.expect(n.value().get("profile") == null);
}

test "resolve: 200, 404, 503 before the certificate, 400" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = try nexus(a);
    const key = sk.unhex(a, vector_key).?;
    const bind = try kv(a, &.{ .{ .key = "subject", .value = .{ .bytes = key } }, .{ .key = "messagebox", .value = cbor.string("https://m") } });
    const cert = try kv(a, &.{.{ .key = "certificate", .value = try kv(a, &.{.{ .key = "subject", .value = cbor.string(vector_key) }}) }});
    const ok = try resolution(a, cfg, "dave", "skein.nexus", bind, cert, null);
    try testing.expectEqual(@as(i128, 200), Value.intOf(ok.get("status")).?);
    const j = try dagjson.decode(a, Value.bytesOf(ok.get("body")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("identityKey")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("certificate").?.get("subject")).?);
    try testing.expectEqualStrings("https://m", Value.str(j.get("messagebox")).?);
    try testing.expectEqual(@as(i128, RESOLUTION_TTL), Value.intOf(j.get("ttl")).?);
    try testing.expect(!j.get("revoked").?.bool);
    const S = struct {
        fn code(al: Allocator, r: Value) ![]const u8 {
            return Value.str((try dagjson.decode(al, Value.bytesOf(r.get("body")).?)).get("error").?.get("code")).?;
        }
    };
    const pending = try resolution(a, cfg, "dave", "skein.nexus", bind, null, null);
    try testing.expectEqual(@as(i128, 503), Value.intOf(pending.get("status")).?);
    try testing.expectEqualStrings("unavailable", try S.code(a, pending));
    const none = try resolution(a, cfg, "nobody", "skein.nexus", null, null, null);
    try testing.expectEqual(@as(i128, 404), Value.intOf(none.get("status")).?);
    try testing.expectEqualStrings("handle-not-found", try S.code(a, none));
    try testing.expectEqual(@as(i128, 404), Value.intOf((try resolution(a, cfg, "dave", "other.example", bind, cert, null)).get("status")).?);
    try testing.expectEqualStrings("malformed-handle", try S.code(a, try resolution(a, cfg, "", "skein.nexus", null, null, null)));
}

test "search: the prefix, its order, the limit and truncated" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("al", (try searchPrefix(a, " Al ")).?);
    try testing.expectEqualStrings("", (try searchPrefix(a, "")).?);
    try testing.expect((try searchPrefix(a, "al+")) == null);
    try testing.expect((try searchPrefix(a, "a b")) == null);
    try testing.expectEqual(@as(usize, SEARCH_DEFAULT), try searchLimit("?q=a", a));
    try testing.expectEqual(@as(usize, 100), try searchLimit("?limit=500", a));
    try testing.expectEqual(@as(usize, 3), try searchLimit("?limit=3", a));
    const key = sk.unhex(a, vector_key).?;
    const R = struct {
        fn row(al: Allocator, h: []const u8, d: []const u8, k: []const u8) !Value {
            return kv(al, &.{.{ .key = "record", .value = try kv(al, &.{ .{ .key = "handle", .value = cbor.string(h) }, .{ .key = "domain", .value = cbor.string(d) }, .{ .key = "subject", .value = .{ .bytes = k } } }) }});
        }
    };
    const rows = Value{ .array = &.{ try R.row(a, "carol", "x", key), try R.row(a, "alice", "x", key), try R.row(a, "bob", "y", key), try R.row(a, "anna", "x", key) } };
    const all = try pickResults(a, rows, "x", 10);
    try testing.expectEqual(@as(usize, 3), all.picked.len);
    try testing.expectEqualStrings("alice", Value.str(all.picked[0].get("handle")).?);
    try testing.expectEqualStrings("carol", Value.str(all.picked[2].get("handle")).?);
    try testing.expect(!all.truncated);
    const two = try pickResults(a, rows, "x", 2);
    try testing.expect(two.truncated);
    try testing.expectEqualStrings("anna", Value.str(two.picked[1].get("handle")).?);
}

test "the manifest: the instance's own key; none (no self.identity) → 503" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"1sat.app\",\"origin\":\"https://id.1sat.app/\",\"name\":\"1sat.app\"}}}"));
    const key = sk.unhex(a, vector_key).?;
    const one = try manifestAnswer(a, cfg, key);
    try testing.expectEqual(@as(i128, 200), Value.intOf(one.get("status")).?);
    const j = try dagjson.decode(a, Value.bytesOf(one.get("body")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("metanet").?.get("trust").?.get("publicKey")).?);
    try testing.expectEqualStrings("1sat.app", Value.str(j.get("metanet").?.get("trust").?.get("name")).?);
    try testing.expectEqualStrings("https://id.1sat.app/.well-known/metanet-handles/resolve", Value.str(j.get("metanet").?.get("handles").?.get("resolve")).?);
    try testing.expectEqualStrings("1.0", Value.str(j.get("metanet").?.get("handles").?.get("version")).?);
    try testing.expectEqual(@as(i128, 503), Value.intOf((try manifestAnswer(a, cfg, null)).get("status")).?);
}

test "the configuration: the domain and origin, defaults" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const none = try configFrom(a, try dagjson.decode(a, "{\"kind\":\"app\"}"));
    try testing.expectEqualStrings("localhost", none.domain);
    try testing.expectEqualStrings("https://localhost", none.origin);
    try testing.expectEqualStrings(ORDFS_CONTENT, none.ordfs);
    try testing.expect(none.messagebox == null);
    const set = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"Skein.Nexus\",\"origin\":\"http://127.0.0.1:8100/\",\"name\":\"\",\"ordfs\":\"\"}}}"));
    try testing.expectEqualStrings("skein.nexus", set.domain);
    try testing.expectEqualStrings("http://127.0.0.1:8100", set.origin);
    try testing.expect(set.name == null);
    try testing.expectEqualStrings("", set.ordfs);
}

test "the manifest file: its rows, no role, the signer purposes it needs, nothing the kernel does not take" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m = try dagjson.decode(a, @import("app_json").text);
    try testing.expectEqualStrings(NAME, Value.str(m.get("name")).?);
    for ([_][]const u8{ "filters", "provides", "requires", "services", "roles" }) |k| try testing.expect(m.get(k) == null);
    // The key work it may ask the signer app for, by purpose (level + protocol), and nothing else.
    const calls = m.get("calls").?.map;
    try testing.expectEqual(@as(usize, 1), calls.len);
    try testing.expectEqualStrings(signer.APP, calls[0].key);
    const names = calls[0].value.array;
    try testing.expectEqual(@as(usize, 2), names.len);
    try testing.expectEqualStrings("2/" ++ SIGNATURE_PROTOCOL, Value.str(names[0]).?);
    try testing.expectEqualStrings("2/" ++ FIELD_PROTOCOL, Value.str(names[1]).?);
    const rows = m.get("routes").?.array;
    try testing.expectEqual(@as(usize, 5), rows.len);
    var seen: usize = 0;
    for (rows) |r| {
        const path = Value.str(r.get("path")).?;
        try testing.expect(std.mem.startsWith(u8, path, "/onboard/"));
        const handler = Value.str(r.get("handler")).?;
        if (eql(u8, path, "/onboard/register")) {
            try testing.expectEqualStrings("onboard.register", handler);
            try testing.expectEqualStrings("user", Value.str(r.get("role")).?);
            try testing.expect(r.get("recheck") == null);
            try testing.expectEqualStrings("onboard.registrable", Value.str(r.get("checks").?.array[0]).?);
            seen += 1;
        }
        if (eql(u8, Value.str(r.get("kind")).?, "read")) {
            try testing.expectEqualStrings("anyone", Value.str(r.get("role")).?);
            seen += 1;
        }
    }
    try testing.expectEqual(@as(usize, 4), seen);
}

// ---------------------------------------------------------------- issuing, natively: the four key operations

const bz = bsvz;

/// The instance of these tests: its private key (the host's, never the app's) and identity key.
fn testInstance() !struct { priv: bz.primitives.ec.PrivateKey, identity: [33]u8 } {
    const priv = try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x42} ** 32);
    return .{ .priv = priv, .identity = (try priv.publicKey()).toCompressedSec1() };
}

fn testIssue(a: Allocator, identity: [33]u8, subject: [33]u8) Issue {
    _ = a;
    var b: [160]u8 = undefined;
    for (&b, 0..) |*x, i| x.* = @intCast((i * 7 + 3) & 0xff);
    return .{ .handle = "dave", .domain = "skein.nexus", .subject = subject, .certifier = identity, .draw = drawOf(b) };
}

/// A copy as the fact holds it, back as a bsvz certificate.
fn certBack(a: Allocator, v: Value) !certs.Certificate {
    const fs = v.get("fields").?.map;
    const fields = try a.alloc(certs.Field, fs.len);
    for (fs, 0..) |e, i| fields[i] = .{ .name = e.key, .value = Value.str(e.value).? };
    return .{
        .type_ = unbase64(a, Value.str(v.get("type")).?).?[0..32].*,
        .serial_number = unbase64(a, Value.str(v.get("serialNumber")).?).?[0..32].*,
        .subject = sk.unhex(a, Value.str(v.get("subject")).?).?[0..33].*,
        .certifier = sk.unhex(a, Value.str(v.get("certifier")).?).?[0..33].*,
        .fields = fields,
        .signature = sk.unhex(a, Value.str(v.get("signature")).?).?,
    };
}

/// The four key operations as the host's wallet answers them — the instance's ProtoWallet over the
/// requests `keyRequests` makes — as `finish`'s continuation hands them on: {frame, check}.
fn answered(a: Allocator, pw: PW, qs: [4]signer.Request) ![4]sk.Outcome {
    var out: [4]sk.Outcome = undefined;
    for (qs, &out) |q, *o| {
        const proto: kd.Protocol = .{ .security_level = q.level, .name = q.protocol };
        const cp: kd.Counterparty = switch (q.counterparty) {
            .anyone => .{ .type_ = .anyone, .public_key = null },
            .key => |k| .{ .type_ = .other, .public_key = try ec.PublicKey.fromSec1(&k) },
            else => return error.TestUnexpectedResult,
        };
        const body: []const u8 = switch (q.op) {
            .create_signature => blk: {
                const sg = try pw.createSignature(a, .{ .protocol = proto, .key_id = q.key_id, .counterparty = cp, .hash_to_directly_sign = q.hash.? });
                break :blk try a.dupe(u8, sg.asSlice());
            },
            .encrypt => try pw.encrypt(a, .{ .protocol = proto, .key_id = q.key_id, .counterparty = cp, .plaintext = q.data.? }),
            else => return error.TestUnexpectedResult,
        };
        var v = cbor.MapBuilder.init(a);
        try v.put("frame", .{ .bytes = try wire.okFrame(a, body) });
        try v.put("check", cbor.string("verified"));
        o.* = .{ .value = v.value() };
    }
    return out;
}

/// `finish`'s reading of the four outcomes over the instance's wallet: the answers.
fn answersBy(a: Allocator, pw: PW, iss: *const Issue, u: *const Issue.Unsigned) !Answers {
    return answersOf(a, &try answered(a, pw, try keyRequests(iss, u)));
}

test "a certificate the app issued verifies against the instance's identity key, and the registrant decrypts its fields" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = try testInstance();
    const subject_priv = try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x11} ** 32);
    const subject = (try subject_priv.publicKey()).toCompressedSec1();
    const iss = testIssue(a, inst.identity, subject);
    const u = try iss.unsigned(a);
    // The four key operations keyRequests asks, as the host's wallet answers them (the instance's
    // ProtoWallet), read as `finish` reads its continuation.
    const ans = try answersBy(a, PW.init(inst.priv), &iss, &u);
    const issued = (try iss.issued(a, u, ans)).ok;
    // Both copies verify (go-sdk's Certificate.Verify, as bsvz has it), certified by the instance.
    const plain = try certBack(a, issued.certificate);
    const held = try certBack(a, issued.holder.get("certificate").?);
    try testing.expect(try plain.verify(a));
    try testing.expect(try held.verify(a));
    try testing.expectEqualSlices(u8, &inst.identity, &plain.certifier);
    try testing.expectEqualSlices(u8, &subject, &held.subject);
    try testing.expectEqualSlices(u8, &plain.serial_number, &held.serial_number);
    try testing.expectEqualStrings(NO_REVOCATION, Value.str(issued.certificate.get("revocationOutpoint")).?);
    try testing.expectEqualStrings(HANDLE_TYPE, Value.str(issued.certificate.get("type")).?);
    // The resolver's copy carries the plaintext; the registrant's wallet recovers each field key
    // from its keyring (decrypt, counterparty the certifier) and decrypts the holder's copy.
    const want = [2][]const u8{ "skein.nexus", "dave" };
    const ring = issued.holder.get("keyringForSubject").?;
    const registrant = PW.init(subject_priv);
    for (FIELD_NAMES, want) |name, text| {
        try testing.expectEqualStrings(text, unbase64(a, Value.str(issued.certificate.get("fields").?.get(name)).?).?);
        const key = try registrant.decrypt(a, .{ .protocol = certs.field_encryption_protocol, .key_id = name, .counterparty = .{ .type_ = .other, .public_key = try ec.PublicKey.fromSec1(&inst.identity) }, .ciphertext = unbase64(a, Value.str(ring.get(name)).?).? });
        const value = unbase64(a, Value.str(issued.holder.get("certificate").?.get("fields").?.get(name)).?).?;
        try testing.expectEqualStrings(text, try certs.decryptField(a, key[0..32].*, value));
    }
    // The same copies bsvz's own certificate signing makes: the instance's signature over the
    // preimage (createSignature over the data) equals the one over its digest.
    const by_data = try PW.init(inst.priv).createSignature(a, .{ .protocol = .{ .security_level = 2, .name = SIGNATURE_PROTOCOL }, .key_id = &u.key_id, .data = u.plain_preimage });
    try testing.expectEqualSlices(u8, by_data.asSlice(), ans.signatures[0].asSlice());
}

test "a signature that does not verify against the instance's key never states a certificate" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = try testInstance();
    const other = try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x43} ** 32);
    const subject = (try (try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x11} ** 32)).publicKey()).toCompressedSec1();
    const iss = testIssue(a, inst.identity, subject);
    const u = try iss.unsigned(a);
    const good = try answersBy(a, PW.init(inst.priv), &iss, &u);
    // Another key's signatures: neither copy verifies.
    try testing.expect(std.mem.indexOf(u8, (try iss.issued(a, u, try answersBy(a, PW.init(other), &iss, &u))).refused, "resolver's copy's signature does not verify") != null);
    // The resolver's copy's signature on the holder's copy: refused.
    var swapped = good;
    swapped.signatures[1] = good.signatures[0];
    try testing.expect(std.mem.indexOf(u8, (try iss.issued(a, u, swapped)).refused, "holder's copy's signature does not verify") != null);
}

test "keyRequests: the four key operations, their protocols, key IDs and counterparties, as frames" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = try testInstance();
    const subject = (try (try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x11} ** 32)).publicKey()).toCompressedSec1();
    const iss = testIssue(a, inst.identity, subject);
    const u = try iss.unsigned(a);
    const qs = try keyRequests(&iss, &u);
    var digests: [2][32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(u.plain_preimage, &digests[0], .{});
    std.crypto.hash.sha2.Sha256.hash(u.holder_preimage, &digests[1], .{});
    for (qs, 0..) |q0, i| {
        // As the signer app gets it: the frame, decoded.
        const q = try signer.decode(try signer.encode(a, q0));
        try testing.expectEqual(@as(u8, 2), q.level);
        try testing.expect(q.privileged != true);
        if (i < 2) {
            try testing.expectEqual(signer.Op.create_signature, q.op);
            try testing.expectEqualStrings(SIGNATURE_PROTOCOL, q.protocol);
            try testing.expectEqualStrings(&u.key_id, q.key_id);
            try testing.expect(q.counterparty == .anyone);
            try testing.expectEqualSlices(u8, &digests[i], &q.hash.?);
            try testing.expect(q.data == null);
        } else {
            try testing.expectEqual(signer.Op.encrypt, q.op);
            try testing.expectEqualStrings(FIELD_PROTOCOL, q.protocol);
            try testing.expectEqualStrings(FIELD_NAMES[i - 2], q.key_id);
            try testing.expectEqualSlices(u8, &subject, &q.counterparty.key);
            try testing.expectEqualSlices(u8, &iss.draw.keys[i - 2], q.data.?);
        }
        // The signer app's names: onboard asks under its two approved purposes.
        try testing.expectEqualStrings(if (i < 2) "2/" ++ SIGNATURE_PROTOCOL else "2/" ++ FIELD_PROTOCOL, (try signer.nameFor(a, q)).?);
    }
}

test "finish: a failed key operation fails the thread with the wallet's message; a failed thread too" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = try testInstance();
    const subject = (try (try bz.primitives.ec.PrivateKey.fromBytes([_]u8{0x11} ** 32)).publicKey()).toCompressedSec1();
    const iss = testIssue(a, inst.identity, subject);
    const u = try iss.unsigned(a);
    var outs = try answered(a, PW.init(inst.priv), try keyRequests(&iss, &u));
    _ = try answersOf(a, &outs);
    var e = cbor.MapBuilder.init(a);
    try e.put("frame", .{ .bytes = try wire.errorFrame(a, 1, "no wallet") });
    try e.put("check", cbor.string("host"));
    outs[2] = .{ .value = e.value() };
    try testing.expectError(error.Reported, answersOf(a, &outs));
    try testing.expectEqualStrings("register: a key operation failed: no wallet", sk.errorText(error.Reported));
    outs[2] = .{ .failed = .{ .kind = "cant-do", .message = "out of fuel" } };
    try testing.expectError(error.Reported, answersOf(a, &outs));
    try testing.expectEqualStrings("register: a key operation failed: out of fuel", sk.errorText(error.Reported));
    try testing.expectError(error.Reported, answersOf(a, outs[0..3]));
}

test "register's fields and the check's pass data round-trip through sk.fields" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = try testInstance();
    const iss = testIssue(a, inst.identity, sk.unhex(a, vector_key).?[0..33].*);
    const r = try sk.fields.decode(Register, a, try sk.fields.encode(a, Register{ .issue = iss, .messagebox = "https://m", .at = 9 }));
    try testing.expectEqualStrings("dave", r.issue.handle);
    try testing.expectEqualStrings("skein.nexus", r.issue.domain);
    try testing.expectEqualSlices(u8, &iss.draw.serial, &r.issue.draw.serial);
    try testing.expectEqualSlices(u8, &iss.draw.keys[1], &r.issue.draw.keys[1]);
    try testing.expectEqualSlices(u8, &iss.draw.ivs[0], &r.issue.draw.ivs[0]);
    try testing.expectEqualSlices(u8, &iss.certifier, &r.issue.certifier);
    try testing.expectEqualSlices(u8, &iss.subject, &r.issue.subject);
    try testing.expectEqualStrings("https://m", r.messagebox);
    try testing.expectEqual(@as(i64, 9), r.at);
    // The same draw gives the same copies: `finish` checks the copies `start` asked to be signed.
    const ua = try iss.unsigned(a);
    const ub = try r.issue.unsigned(a);
    try testing.expectEqualSlices(u8, ua.plain_preimage, ub.plain_preimage);
    try testing.expectEqualSlices(u8, ua.holder_preimage, ub.holder_preimage);
    const p = try sk.fields.fromValue(Passed, a, try sk.fields.toValue(a, Passed{ .handle = "dave", .subject = iss.subject, .messagebox = "https://m", .new_key = true }));
    try testing.expectEqualStrings("dave", p.handle);
    try testing.expectEqualSlices(u8, &iss.subject, &p.subject);
    try testing.expect(p.new_key);
    const pp = try sk.fields.fromValue(ProfilePassed, a, try sk.fields.toValue(a, ProfilePassed{ .handle = "dave", .subject = &iss.subject }));
    try testing.expectEqualSlices(u8, &iss.subject, pp.subject);
}

test "the program: its classes, checks and reads are the manifest's handlers and checks" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m = try dagjson.decode(a, @import("app_json").text);
    var names: std.ArrayList([]const u8) = .empty;
    for (m.get("routes").?.array) |r| {
        try names.append(a, Value.str(r.get("handler")).?);
        if (r.get("checks")) |cs| for (cs.array) |c| try names.append(a, Value.str(c).?);
    }
    var n: usize = 0;
    inline for (.{ spec.classes, spec.checks, spec.reads }) |group|
        inline for (@typeInfo(@TypeOf(group)).@"struct".fields) |f| {
            var found = false;
            for (names.items) |x| found = found or eql(u8, x, NAME ++ "." ++ f.name);
            try testing.expect(found);
            n += 1;
        };
    try testing.expectEqual(names.items.len, n);
    try testing.expect(register.has("start") and register.has("finish") and !register.has("next"));
}
