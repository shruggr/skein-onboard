//! onboard: the host's BRC-169 server, a skein app (skein next, event-first). It registers handles
//! (name@domain → an identity key), issues each its BRC-52 certificate AS THE INSTANCE, keeps each
//! holder's signed profile, and answers resolve, search and the manifest from the event index. Its
//! storage is facts and nothing else: no head.
//!
//! The rows (etc/app.json; the image puts the public paths at its root, image/etc/apps.json):
//!
//!   POST /onboard/register   request, role user, check onboard.registrable → step register
//!   POST /onboard/profile    request, role user, check onboard.profilable → step profile
//!   GET  /onboard/resolve    read, anyone → resolve       (BRC-169 §5.2, §5.3)
//!   GET  /onboard/search     read, anyone → search        (BRC-169 §5.6, by handle prefix)
//!   GET  /onboard/manifest.json  read, anyone → manifest  (BRC-169 §5.1: the instance's key)
//!
//! The facts (`<h>` a handle, a DNS label; `<hex>` an identity key in lower-case hex):
//!
//!   onboard/handle/<h>       one per issue: {handle, domain, subject, messagebox, serialNumber, at, request}
//!   onboard/key/<hex>        the key's one handle, on its first registration: {handle, subject, at, request}
//!   onboard/certificate/<h>  one per issue: {handle, domain, subject, messagebox, serialNumber, binding,
//!                            certificate, holder: {certificate, keyringForSubject}, at, request}
//!   onboard/profile/<h>      one per profile written: {handle, subject, profile, signature, at, request}
//!
//! A registration: `registrable` refuses (nothing written) a malformed body, a key other than the
//! caller's, a registration signature that does not verify, a reserved name, a key holding another
//! handle, a handle another key holds — as the row's check; the commit lands only if the instance's
//! head is still the one the check read, so of two racing registrations of a name the second is
//! checked again and refused. Its step issues the certificate, both copies, AS THE INSTANCE (the
//! certifier is the instance's identity key, `self.identity`), then emits the binding, the key's fact
//! (first time) and the certificate fact, and answers the holder's copy. NOT BUILT YET (held,
//! 2026-12-07: how an app reaches the key operations is the owner's decision): until then the step
//! fails before it writes anything (`issue`). The serial number is base64 of the SHA-256 digest the
//! registration request record's CID names: one per issue.
const std = @import("std");
const cbor = @import("cbor");
const cid = cbor.cidm;
const sk = @import("sk");
const app = @import("app");
const check = @import("check");
const dagjson = @import("dagjson");
const secp = @import("secp");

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
    return sk.main(NAME, run);
}

fn run(a: Allocator) !void {
    const in = try sk.input(a);
    const f = route(in) orelse return sk.report("onboard runs register, profile as request steps; registrable, profilable as checks; resolve, search, manifest as read rows");
    switch (f) {
        .register => return sk.answer(a, try register(a, in)),
        .profile => return sk.answer(a, try profileStep(a, in)),
        .registrable => return sk.answer(a, try registrable(a, try callArg(a, in))),
        .profilable => return sk.answer(a, try profilable(a, try callArg(a, in))),
        .resolve => return sk.answer(a, try resolve(a, try callArg(a, in))),
        .search => return sk.answer(a, try search(a, try callArg(a, in))),
        .manifest => return sk.answer(a, try manifest(a, in)),
    }
}

fn callArg(a: Allocator, in: Value) !Value {
    return cbor.decode(a, Value.bytesOf(in.get("arg")) orelse "") catch sk.report("the argument is not dag-cbor");
}

pub const Fn = enum { register, profile, registrable, profilable, resolve, search, manifest };

/// Which function an input is, and only the way the kernel runs it. Null: anything else.
pub fn route(in: Value) ?Fn {
    const kind = Value.str(in.get("kind")) orelse return null;
    if (eql(u8, kind, "step")) {
        const args = in.get("args") orelse return null;
        const f = Value.str(args.get("fn")) orelse return null;
        inline for (.{ Fn.register, Fn.profile }) |x| if (eql(u8, f, @tagName(x))) return x;
        return null;
    }
    if (eql(u8, kind, "call")) {
        const f = Value.str(in.get("fn")) orelse return null;
        if (check.isCheck(in)) {
            inline for (.{ Fn.registrable, Fn.profilable }) |x| if (eql(u8, f, @tagName(x))) return x;
            return null;
        }
        if (flag(in, "read")) {
            inline for (.{ Fn.resolve, Fn.search, Fn.manifest }) |x| if (eql(u8, f, @tagName(x))) return x;
        }
    }
    return null;
}

fn flag(v: Value, key: []const u8) bool {
    const x = v.get(key) orelse return false;
    return x == .bool and x.bool;
}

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

/// `config.onboard` of the app record.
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

fn config(a: Allocator) !Config {
    return configFrom(a, try app.manifestOf(a, NAME));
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

/// The serial number of an issue: base64 of the SHA-256 digest the registration request record's CID names.
pub fn serialOf(a: Allocator, request: []const u8) ![]u8 {
    const p = try cid.parts(request);
    return base64(a, p.digest);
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
    return try std.fmt.allocPrint(a, "{s}_{d}", .{ try sk.hex(a, &txid), vout });
}

fn concat(a: Allocator, x: []const u8, y: []const u8) ![]u8 {
    return std.mem.concat(a, u8, &.{ x, y });
}

pub fn handleName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, HANDLE_FACT, h);
}
pub fn keyName(a: Allocator, key: []const u8) ![]u8 {
    return concat(a, KEY_FACT, try sk.hex(a, key));
}
pub fn certificateName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, CERTIFICATE_FACT, h);
}
pub fn profileName(a: Allocator, h: []const u8) ![]u8 {
    return concat(a, PROFILE_FACT, h);
}

/// The latest fact under `name` (one backward step in the index), its record, or null.
fn latest(a: Allocator, name: []const u8) !?Value {
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string(name));
    try q.put("latest", .{ .bool = true });
    const rows = try sk.events(a, q.value());
    if (rows != .array or rows.array.len == 0) return null;
    return rows.array[rows.array.len - 1].get("record");
}

fn at(in: Value) i128 {
    return Value.intOf(in.get("at")) orelse 0;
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

/// `{status: "error", code, description}`: a step's refusal, in the shape the host gives a check's.
fn errorAnswer(a: Allocator, r: Refuse) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.string("error"));
    try m.put("code", cbor.string(r.code));
    try m.put("description", cbor.string(r.reason));
    return jsonAnswer(a, r.status, m.value());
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

/// A refusal: a check's `{reject}`, or a step's answer.
pub const Refuse = struct { status: u16, code: []const u8, reason: []const u8 };

fn rejectOf(a: Allocator, r: Refuse) !Value {
    return check.reject(a, r.status, r.code, r.reason);
}

fn principalOf(arg: Value) ?[]const u8 {
    return check.principal(arg) orelse Value.bytesOf(arg.get("caller"));
}

// ---------------------------------------------------------------- the request's body

fn isPost(x: Value) bool {
    return eql(u8, Value.str(x.get("method")) orelse "", "POST");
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
    if (!secp.isIdentity(key) or !isHex(sig)) return .{ .fail = want };
    if (!isLabel(username)) return .{ .fail = .{ .status = 400, .code = "ERR_INVALID_REGISTRATION", .reason = "the username is a host name label: a-z, 0-9 and -, at most 63" } };
    return .{ .ok = .{ .username = username, .key = sk.unhex(a, key).?, .signature = sk.unhex(a, sig).? } };
}

/// What the registrant signs: `register <username>@<domain>`.
pub fn registerText(a: Allocator, username: []const u8, domain: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "register {s}@{s}", .{ username, domain });
}

/// Whether `signature` is the key's over `register <username>@<domain>`.
pub fn registrationSigned(a: Allocator, r: Registration, domain: []const u8) !bool {
    return secp.verifyAnyoneKey(r.key, 2, REGISTER_PROTOCOL, r.username, try registerText(a, r.username, domain), r.signature);
}

/// The registration as `registrable` decides it, over the latest `onboard/key/<hex>` (`key_rec`) and
/// `onboard/handle/<h>` (`bind_rec`) facts — pure, the check's and the step's.
pub const RegDecision = union(enum) { ok: Registration, refused: Refuse };

pub fn registration(a: Allocator, x: Value, principal: ?[]const u8, cfg: Config, key_rec: ?Value, bind_rec: ?Value) !RegDecision {
    if (!isPost(x)) return .{ .refused = .{ .status = 405, .code = "ERR_METHOD", .reason = "POST {username, identityKey, signature}" } };
    const caller = principal orelse return .{ .refused = .{ .status = 401, .code = "ERR_UNSIGNED", .reason = "registration needs a BRC-104 session: the registrant is its identity" } };
    const reg = switch (try parseRegistration(a, Value.bytesOf(x.get("body")) orelse "")) {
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
fn usernameOf(a: Allocator, x: Value) !?Registration {
    return switch (try parseRegistration(a, Value.bytesOf(x.get("body")) orelse "")) {
        .ok => |r| r,
        .fail => null,
    };
}

/// The decision with its two latest reads.
fn decideRegistration(a: Allocator, x: Value, principal: ?[]const u8, cfg: Config) !RegDecision {
    var key_rec: ?Value = null;
    var bind_rec: ?Value = null;
    if (try usernameOf(a, x)) |r| {
        key_rec = try latest(a, try keyName(a, r.key));
        bind_rec = try latest(a, try handleName(a, r.username));
    }
    return registration(a, x, principal, cfg, key_rec, bind_rec);
}

/// `registrable`: the register row's check.
fn registrable(a: Allocator, arg: Value) !Value {
    return switch (try decideRegistration(a, arg, principalOf(arg), try config(a))) {
        .ok => check.pass(a, .{}),
        .refused => |r| rejectOf(a, r),
    };
}

/// The binding fact.
pub fn handleFact(a: Allocator, reg: Registration, domain: []const u8, messagebox: []const u8, serial: []const u8, when: i128, request: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try handleName(a, reg.username)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("domain", cbor.string(domain));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("messagebox", cbor.string(messagebox));
    try m.put("serialNumber", cbor.string(serial));
    try m.put("at", cbor.int(when));
    try m.put("request", cbor.cidv(request));
    return m.value();
}

pub fn keyFact(a: Allocator, reg: Registration, when: i128, request: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try keyName(a, reg.key)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("at", cbor.int(when));
    try m.put("request", cbor.cidv(request));
    return m.value();
}

/// The messagebox an issue is certified with: a held handle keeps its own; a new one the configured.
pub fn messageboxFor(cfg: Config, bind_rec: ?Value) ?[]const u8 {
    if (bind_rec) |b| if (Value.str(b.get("messagebox"))) |m| return m;
    return cfg.messagebox;
}

/// `register`: the request's step. Decided again (as the check decided it at this same head); then
/// the certificate is issued, both copies (`issue`), and the binding, the key's fact (first time) and
/// the certificate fact are emitted. The answer is the holder's copy.
fn register(a: Allocator, in: Value) !Value {
    const args = in.get("args") orelse return sk.report("no args");
    const request = Value.cidOf(args.get("request")) orelse return sk.report("the step names no request");
    const cfg = try config(a);
    const caller = Value.bytesOf(args.get("caller"));
    const r = try usernameOf(a, args);
    const key_rec: ?Value = if (r) |x| try latest(a, try keyName(a, x.key)) else null;
    const bind_rec: ?Value = if (r) |x| try latest(a, try handleName(a, x.username)) else null;
    const reg = switch (try registration(a, args, caller, cfg, key_rec, bind_rec)) {
        .ok => |x| x,
        // Cannot be after the check at this same head; answered as the check would refuse it.
        .refused => |x| return errorAnswer(a, x),
    };
    const serial = try serialOf(a, request);
    const mb = messageboxFor(cfg, bind_rec) orelse "";
    const issued = try issue(a, in, reg, cfg.domain, serial);
    const when = at(in);
    const binding = try sk.emitEvent(a, try handleFact(a, reg, cfg.domain, mb, serial, when, request));
    if (key_rec == null) _ = try sk.emitEvent(a, try keyFact(a, reg, when, request));
    const fact = try certificateFact(a, reg, cfg.domain, mb, serial, binding, issued, when, request);
    _ = try sk.emitEvent(a, fact);
    return registeredAnswer(a, fact);
}

/// A registration's certificate: the resolver's copy (fields base64 of the plaintext) and the holder's
/// `{certificate, keyringForSubject}` (fields encrypted, the field keys encrypted for the subject),
/// both as a BRC-169 resolution carries a certificate: `{type, serialNumber, subject, certifier,
/// revocationOutpoint, fields, signature}`, the keys and the signature hex.
pub const Issued = struct { certificate: Value, holder: Value };

/// The certificate of `reg`@`domain`, serial `serial`, issued as the instance. NOT BUILT YET (held,
/// 2026-12-07): the four key operations it needs (createSignature for each copy, encrypt of each
/// field key for the subject) wait on the owner's decision of how an app reaches them. Until then it
/// fails, before the step writes anything.
fn issue(a: Allocator, in: Value, reg: Registration, domain: []const u8, serial: []const u8) !Issued {
    _ = .{ a, in, reg, domain, serial };
    return sk.report("register: issuing the handle's certificate is not built yet (held: how the app reaches the key operations)");
}

pub fn certificateFact(a: Allocator, reg: Registration, domain: []const u8, messagebox: []const u8, serial: []const u8, binding: []const u8, issued: Issued, when: i128, request: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try certificateName(a, reg.username)));
    try m.put("handle", cbor.string(reg.username));
    try m.put("domain", cbor.string(domain));
    try m.put("subject", .{ .bytes = reg.key });
    try m.put("messagebox", cbor.string(messagebox));
    try m.put("serialNumber", cbor.string(serial));
    try m.put("binding", cbor.cidv(binding));
    try m.put("certificate", issued.certificate);
    try m.put("holder", issued.holder);
    try m.put("at", cbor.int(when));
    try m.put("request", cbor.cidv(request));
    return m.value();
}

/// The registration's answer (the page's contract): the holder's copy and its keyring.
pub fn registeredAnswer(a: Allocator, c: Value) !Value {
    const holder: Value = c.get("holder") orelse .null;
    var m = cbor.MapBuilder.init(a);
    try m.put("handle", c.get("handle"));
    try m.put("domain", c.get("domain"));
    try m.put("identityKey", cbor.string(try sk.hex(a, Value.bytesOf(c.get("subject")) orelse "")));
    try m.put("messagebox", c.get("messagebox"));
    try m.put("certificate", holder.get("certificate"));
    try m.put("keyringForSubject", holder.get("keyringForSubject"));
    return jsonAnswer(a, 200, m.value());
}

// ---------------------------------------------------------------- the profile

/// A signed profile record checked: the holder's signature over the DAG-CBOR bytes, a map whose
/// `domain` is ours, `name` text, `avatar` 36 bytes.
pub fn checkProfile(a: Allocator, subject: []const u8, bytes: []const u8, signature: []const u8, domain: []const u8) !?[]const u8 {
    if (!secp.verifyAnyoneKey(subject, 1, PROFILE_PROTOCOL, PROFILE_KEY_ID, bytes, signature)) return "the signature does not verify for the handle's key";
    const p = cbor.decode(a, bytes) catch return "the record is not DAG-CBOR";
    if (p != .map) return "the record is not a map";
    if (!eql(u8, Value.str(p.get("domain")) orelse "", domain)) return try std.fmt.allocPrint(a, "the record's domain is not {s}", .{domain});
    if (p.get("name")) |n| if (n != .string) return "name: not text";
    if (p.get("avatar")) |v| if (v != .bytes or v.bytes.len != 36) return "avatar: not a 36-byte outpoint";
    return null;
}

pub const Profile = struct { handle: []const u8, subject: []const u8, bytes: []const u8, signature: []const u8 };

/// The handle a profile body names (lower-cased), or null.
fn profileHandle(a: Allocator, x: Value) !?[]const u8 {
    const b = dagjson.decode(a, Value.bytesOf(x.get("body")) orelse "") catch return null;
    if (b != .map) return null;
    const h = try std.ascii.allocLowerString(a, Value.str(b.get("handle")) orelse "");
    return if (isLabel(h)) h else null;
}

/// The profile request as `profilable` decides it (pure), over the handle's latest binding.
pub const ProfileDecision = union(enum) { ok: Profile, refused: Refuse };

pub fn profileDecision(a: Allocator, x: Value, cfg: Config, bind_rec: ?Value) !ProfileDecision {
    const want: Refuse = .{ .status = 400, .code = "ERR_INVALID_PROFILE", .reason = "want {handle, record (base64), signature (hex)}" };
    if (!isPost(x)) return .{ .refused = .{ .status = 405, .code = "ERR_METHOD", .reason = "POST {handle, record, signature}" } };
    const b = dagjson.decode(a, Value.bytesOf(x.get("body")) orelse "") catch return .{ .refused = .{ .status = 400, .code = "ERR_INVALID_PROFILE", .reason = "the body is not JSON" } };
    if (b != .map) return .{ .refused = want };
    const handle = try std.ascii.allocLowerString(a, Value.str(b.get("handle")) orelse "");
    const bytes = unbase64(a, Value.str(b.get("record")) orelse "") orelse return .{ .refused = want };
    const sig = Value.str(b.get("signature")) orelse "";
    if (!isHex(sig) or bytes.len == 0) return .{ .refused = want };
    const bind = bind_rec orelse return .{ .refused = .{ .status = 404, .code = "ERR_NO_HANDLE", .reason = try std.fmt.allocPrint(a, "no handle {s}@{s} here", .{ handle, cfg.domain }) } };
    const subject = Value.bytesOf(bind.get("subject")) orelse "";
    const der = sk.unhex(a, sig).?;
    if (try checkProfile(a, subject, bytes, der, cfg.domain)) |why|
        return .{ .refused = .{ .status = if (std.mem.startsWith(u8, why, "the signature")) 401 else 400, .code = if (std.mem.startsWith(u8, why, "the signature")) "ERR_PROFILE_SIGNATURE" else "ERR_INVALID_PROFILE", .reason = why } };
    return .{ .ok = .{ .handle = handle, .subject = subject, .bytes = bytes, .signature = der } };
}

fn decideProfile(a: Allocator, x: Value, cfg: Config) !ProfileDecision {
    const bind: ?Value = if (try profileHandle(a, x)) |h| try latest(a, try handleName(a, h)) else null;
    return profileDecision(a, x, cfg, bind);
}

fn profilable(a: Allocator, arg: Value) !Value {
    return switch (try decideProfile(a, arg, try config(a))) {
        .ok => check.pass(a, .{}),
        .refused => |r| rejectOf(a, r),
    };
}

pub fn profileFact(a: Allocator, p: Profile, when: i128, request: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try profileName(a, p.handle)));
    try m.put("handle", cbor.string(p.handle));
    try m.put("subject", .{ .bytes = p.subject });
    try m.put("profile", .{ .bytes = p.bytes });
    try m.put("signature", .{ .bytes = p.signature });
    try m.put("at", cbor.int(when));
    try m.put("request", cbor.cidv(request));
    return m.value();
}

fn profileStep(a: Allocator, in: Value) !Value {
    const args = in.get("args") orelse return sk.report("no args");
    const request = Value.cidOf(args.get("request")) orelse return sk.report("the step names no request");
    const cfg = try config(a);
    const p = switch (try decideProfile(a, args, cfg)) {
        .ok => |x| x,
        .refused => |r| return errorAnswer(a, r),
    };
    const f = try profileFact(a, p, at(in), request);
    _ = try sk.emitEvent(a, f);
    var out = cbor.MapBuilder.init(a);
    try out.put("handle", cbor.string(p.handle));
    try putProfileFields(a, &out, f, p.subject, cfg);
    return jsonAnswer(a, 200, out.value());
}

/// The fields a resolution and a search result carry for the handle's profile (skein #104): the
/// signed record as served, and §5.6's hints derived from it. Only a profile of the binding's subject.
pub fn putProfileFields(a: Allocator, m: *cbor.MapBuilder, p: Value, subject: []const u8, cfg: Config) !void {
    if (!eql(u8, Value.bytesOf(p.get("subject")) orelse "", subject)) return;
    const bytes = Value.bytesOf(p.get("profile")) orelse return;
    const v = cbor.decode(a, bytes) catch return;
    var s = cbor.MapBuilder.init(a);
    try s.put("record", cbor.string(try base64(a, bytes)));
    try s.put("signature", cbor.string(try sk.hex(a, Value.bytesOf(p.get("signature")) orelse "")));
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
    try m.put("identityKey", cbor.string(try sk.hex(a, subject)));
    try m.put("certificate", c.get("certificate"));
    try m.put("messagebox", b.get("messagebox"));
    try m.put("ttl", cbor.int(RESOLUTION_TTL));
    try m.put("revoked", .{ .bool = false });
    if (prof) |p| try putProfileFields(a, &m, p, subject, cfg);
    return jsonAnswer(a, 200, m.value());
}

fn resolve(a: Allocator, arg: Value) !Value {
    const cfg = try config(a);
    const q = (try queryParam(a, Value.str(arg.get("query")) orelse "", "handle")) orelse "";
    const p = try parseHandle(a, q, cfg.domain);
    if (p.handle.len == 0 or !isLabel(p.handle) or !eql(u8, p.domain, cfg.domain)) return resolution(a, cfg, p.handle, p.domain, null, null, null);
    return resolution(a, cfg, p.handle, p.domain, try latest(a, try handleName(a, p.handle)), try latest(a, try certificateName(a, p.handle)), try latest(a, try profileName(a, p.handle)));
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

fn search(a: Allocator, arg: Value) !Value {
    const cfg = try config(a);
    const query = Value.str(arg.get("query")) orelse "";
    const n = try searchLimit(query, a);
    var results: std.ArrayList(Value) = .empty;
    var truncated = false;
    if (try searchPrefix(a, (try queryParam(a, query, "q")) orelse "")) |prefix| {
        var q = cbor.MapBuilder.init(a);
        try q.put("prefix", cbor.string(try handleName(a, prefix)));
        try q.put("latest", .{ .bool = true });
        const pick = try pickResults(a, try sk.events(a, q.value()), cfg.domain, n);
        truncated = pick.truncated;
        for (pick.picked) |rec| {
            const h = Value.str(rec.get("handle")).?;
            const subject = Value.bytesOf(rec.get("subject")).?;
            var m = cbor.MapBuilder.init(a);
            try m.put("handle", cbor.string(h));
            try m.put("identityKey", cbor.string(try sk.hex(a, subject)));
            if (try latest(a, try profileName(a, h))) |p| try putProfileFields(a, &m, p, subject, cfg);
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

/// The instance's identity key from an input's `self.identity` (the kernel writes it), or null.
pub fn identityOf(a: Allocator, in: Value) !?[]const u8 {
    const self: Value = in.get("self") orelse return null;
    const k = (try sk.keyOf(a, self.get("identity"))) orelse return null;
    return if (secp.isKey(k)) k else null;
}

/// §5.1 (pure): the trust anchor — the instance's own key, the certificates' certifier — and the
/// endpoints.
pub fn manifestAnswer(a: Allocator, cfg: Config, identity: ?[]const u8) !Value {
    const certifier = identity orelse return plainError(a, 503, "no identity key in the input (self.identity)");
    var t = cbor.MapBuilder.init(a);
    try t.put("name", cbor.optStr(cfg.name));
    try t.put("note", cbor.optStr(cfg.note));
    try t.put("icon", cbor.optStr(cfg.icon));
    try t.put("publicKey", cbor.string(try sk.hex(a, certifier)));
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

fn manifest(a: Allocator, in: Value) !Value {
    return manifestAnswer(a, try config(a), try identityOf(a, in));
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

fn kv(a: Allocator, es: []const cbor.Entry) !Value {
    return .{ .map = try a.dupe(cbor.Entry, es) };
}

/// A request's fields as a step's args or a check's arg carry them.
fn testReq(a: Allocator, method: []const u8, ct: ?[]const u8, body: []const u8) !Value {
    var hs = cbor.MapBuilder.init(a);
    if (ct) |c| try hs.put("content-type", cbor.string(c));
    var m = cbor.MapBuilder.init(a);
    try m.put("method", cbor.string(method));
    try m.put("headers", hs.value());
    try m.put("body", .{ .bytes = body });
    return m.value();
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

test "route: each function only the way the kernel runs it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const T = struct {
        fn step(al: Allocator, f: []const u8) !Value {
            return kv(al, &.{ .{ .key = "kind", .value = cbor.string("step") }, .{ .key = "args", .value = try kv(al, &.{.{ .key = "fn", .value = cbor.string(f) }}) } });
        }
        fn call(al: Allocator, f: []const u8, mode: ?[]const u8) !Value {
            var m = cbor.MapBuilder.init(al);
            try m.put("kind", cbor.string("call"));
            try m.put("fn", cbor.string(f));
            if (mode) |x| try m.put(x, .{ .bool = true });
            return m.value();
        }
    };
    try testing.expectEqual(Fn.register, route(try T.step(a, "register")).?);
    try testing.expectEqual(Fn.profile, route(try T.step(a, "profile")).?);
    // The host-side certifier's and the import's functions are gone.
    try testing.expect(route(try T.step(a, "certified")) == null);
    try testing.expect(route(try T.step(a, "imported")) == null);
    try testing.expect(route(try T.call(a, "certifiable", "check")) == null);
    try testing.expect(route(try T.call(a, "importable", "check")) == null);
    try testing.expectEqual(Fn.registrable, route(try T.call(a, "registrable", "check")).?);
    try testing.expectEqual(Fn.profilable, route(try T.call(a, "profilable", "check")).?);
    try testing.expectEqual(Fn.resolve, route(try T.call(a, "resolve", "read")).?);
    try testing.expectEqual(Fn.search, route(try T.call(a, "search", "read")).?);
    try testing.expectEqual(Fn.manifest, route(try T.call(a, "manifest", "read")).?);
    try testing.expect(route(try T.step(a, "resolve")) == null);
    try testing.expect(route(try T.step(a, "registrable")) == null);
    try testing.expect(route(try T.call(a, "register", "check")) == null);
    try testing.expect(route(try T.call(a, "registrable", "read")) == null);
    try testing.expect(route(try T.call(a, "registrable", null)) == null);
    try testing.expect(route(try T.call(a, "search", "check")) == null);
    try testing.expect(route(try T.step(a, "call")) == null);
    try testing.expect(route(try T.call(a, "paymail", "read")) == null);
}

test "names and the serial number" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = sk.unhex(a, vector_key).?;
    try testing.expectEqualStrings("onboard/handle/dave", try handleName(a, "dave"));
    try testing.expectEqualStrings("onboard/key/" ++ vector_key, try keyName(a, k));
    try testing.expectEqualStrings("onboard/certificate/dave", try certificateName(a, "dave"));
    try testing.expectEqualStrings("onboard/profile/dave", try profileName(a, "dave"));
    const req = try cbor.cidOfValue(a, cbor.string("a request"));
    const s = try serialOf(a, req);
    try testing.expectEqual(@as(usize, 44), s.len);
    try testing.expect(s[43] == '=');
    try testing.expectEqualSlices(u8, (try cid.parts(req)).digest, unbase64(a, s).?);
    try testing.expect(!eql(u8, s, try serialOf(a, try cbor.cidOfValue(a, cbor.string("another")))));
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
    const x = try testReq(a, "POST", "application/json", try daveBody(a));
    try testing.expectEqualStrings("dave", (try registration(a, x, k, cfg, null, null)).ok.username);
    // The key's own handle again (a re-issue) passes.
    const mine = try kv(a, &.{ .{ .key = "subject", .value = .{ .bytes = k } }, .{ .key = "messagebox", .value = cbor.string("https://old/messagebox") } });
    const held = try kv(a, &.{.{ .key = "handle", .value = cbor.string("dave") }});
    try testing.expect((try registration(a, x, k, cfg, held, mine)) == .ok);
    const R = struct {
        fn code(r: anytype) []const u8 {
            return r.refused.code;
        }
    };
    try testing.expectEqualStrings("ERR_METHOD", R.code(try registration(a, try testReq(a, "GET", null, ""), k, cfg, null, null)));
    try testing.expectEqualStrings("ERR_UNSIGNED", R.code(try registration(a, x, null, cfg, null, null)));
    try testing.expectEqualStrings("ERR_INVALID_REGISTRATION", R.code(try registration(a, try testReq(a, "POST", null, "{"), k, cfg, null, null)));
    try testing.expectEqualStrings("ERR_IDENTITY_MISMATCH", R.code(try registration(a, x, other, cfg, null, null)));
    const lh = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"localhost\",\"messagebox\":\"m\"}}}"));
    const bad = try registration(a, x, k, lh, null, null);
    try testing.expectEqual(@as(u16, 401), bad.refused.status);
    try testing.expectEqualStrings("ERR_REGISTRATION_SIGNATURE", bad.refused.code);
    const another = try kv(a, &.{.{ .key = "handle", .value = cbor.string("bob") }});
    const r1 = try registration(a, x, k, cfg, another, null);
    try testing.expectEqualStrings("ERR_KEY_HAS_HANDLE", r1.refused.code);
    try testing.expectEqualStrings("already registered as bob", r1.refused.reason);
    const taken = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = other } }});
    const r2 = try registration(a, x, k, cfg, null, taken);
    try testing.expectEqual(@as(u16, 409), r2.refused.status);
    try testing.expectEqualStrings("username dave is taken", r2.refused.reason);
    const nomb = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"skein.nexus\"}}}"));
    try testing.expectEqualStrings("ERR_NO_MESSAGEBOX", R.code(try registration(a, x, k, nomb, null, null)));
    // A held handle needs no configured messagebox: it keeps its own.
    try testing.expect((try registration(a, x, k, nomb, held, mine)) == .ok);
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
    const req = try cbor.cidOfValue(a, cbor.string("request 1"));
    const serial = try serialOf(a, req);
    const h = try handleFact(a, reg, "skein.nexus", "https://m", serial, 5, req);
    try testing.expectEqualStrings("onboard/handle/dave", Value.str(h.get("event")).?);
    try testing.expectEqualSlices(u8, reg.key, Value.bytesOf(h.get("subject")).?);
    try testing.expectEqualStrings(serial, Value.str(h.get("serialNumber")).?);
    const kf = try keyFact(a, reg, 5, req);
    try testing.expectEqualStrings("onboard/key/" ++ vector_key, Value.str(kf.get("event")).?);
    // The certificate fact, and the registration's answer from it: the holder's copy and keyring.
    const bid = try cbor.cidOfValue(a, h);
    const plain = try kv(a, &.{.{ .key = "serialNumber", .value = cbor.string(serial) }});
    const held = try kv(a, &.{.{ .key = "fields", .value = try kv(a, &.{.{ .key = "handle", .value = cbor.string("Y2lwaGVy") }}) }});
    const ring = try kv(a, &.{ .{ .key = "handle", .value = cbor.string("a2V5") }, .{ .key = "domain", .value = cbor.string("a2V5") } });
    const holder = try kv(a, &.{ .{ .key = "certificate", .value = held }, .{ .key = "keyringForSubject", .value = ring } });
    const fact = try certificateFact(a, reg, "skein.nexus", "https://m", serial, bid, .{ .certificate = plain, .holder = holder }, 9, req);
    try testing.expectEqualStrings("onboard/certificate/dave", Value.str(fact.get("event")).?);
    try testing.expectEqualStrings("https://m", Value.str(fact.get("messagebox")).?);
    try testing.expectEqualSlices(u8, bid, Value.cidOf(fact.get("binding")).?);
    try testing.expect(fact.get("issue") == null);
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
    const x = try testReq(a, "POST", "application/json", body);
    const bind = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = key } }});
    const p = (try profileDecision(a, x, cfg, bind)).ok;
    try testing.expectEqualStrings("dave", p.handle);
    try testing.expectEqualStrings("ERR_NO_HANDLE", (try profileDecision(a, x, cfg, null)).refused.code);
    const other = try kv(a, &.{.{ .key = "subject", .value = .{ .bytes = sk.unhex(a, other_key).? } }});
    try testing.expectEqual(@as(u16, 401), (try profileDecision(a, x, cfg, other)).refused.status);
    try testing.expectEqualStrings("ERR_INVALID_PROFILE", (try profileDecision(a, try testReq(a, "POST", null, "{\"handle\":\"dave\"}"), cfg, bind)).refused.code);
    const req = try cbor.cidOfValue(a, cbor.string("p"));
    const f = try profileFact(a, p, 1, req);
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

test "the manifest: the instance's own key; none in the input → 503" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cfg = try configFrom(a, try dagjson.decode(a, "{\"config\":{\"onboard\":{\"domain\":\"1sat.app\",\"origin\":\"https://id.1sat.app/\",\"name\":\"1sat.app\"}}}"));
    const key = sk.unhex(a, vector_key).?;
    // A read's input as the kernel writes it: self {handle, identity}.
    const in = try kv(a, &.{.{ .key = "self", .value = try kv(a, &.{ .{ .key = "handle", .value = cbor.string("accounts") }, .{ .key = "identity", .value = .{ .bytes = key } } }) }});
    try testing.expectEqualSlices(u8, key, (try identityOf(a, in)).?);
    const one = try manifestAnswer(a, cfg, try identityOf(a, in));
    try testing.expectEqual(@as(i128, 200), Value.intOf(one.get("status")).?);
    const j = try dagjson.decode(a, Value.bytesOf(one.get("body")).?);
    try testing.expectEqualStrings(vector_key, Value.str(j.get("metanet").?.get("trust").?.get("publicKey")).?);
    try testing.expectEqualStrings("1sat.app", Value.str(j.get("metanet").?.get("trust").?.get("name")).?);
    try testing.expectEqualStrings("https://id.1sat.app/.well-known/metanet-handles/resolve", Value.str(j.get("metanet").?.get("handles").?.get("resolve")).?);
    try testing.expectEqualStrings("1.0", Value.str(j.get("metanet").?.get("handles").?.get("version")).?);
    try testing.expect((try identityOf(a, try kv(a, &.{}))) == null);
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

test "the manifest file: its rows, no role, nothing the kernel does not take" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m = try dagjson.decode(a, @import("app_json").text);
    try testing.expectEqualStrings(NAME, Value.str(m.get("name")).?);
    for ([_][]const u8{ "filters", "provides", "requires", "services", "roles" }) |k| try testing.expect(m.get(k) == null);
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
