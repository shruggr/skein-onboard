package certify

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/keys"
	"github.com/shruggr/skein/gohost/pool"
)

func newKey(t *testing.T) *ec.PrivateKey {
	t.Helper()
	k, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The certifier key: KeyFromHome = DeriveKey(the home's master.key) = @bsv/sdk's
// KeyDeriver(master).derivePrivateKey([2, "skein provider"], "certifier", "self") (the released host's
// signer.ts certifierKey); not any instance's key.
func TestKey(t *testing.T) {
	home := t.TempDir()
	if _, err := KeyFromHome(home); err == nil {
		t.Fatal("KeyFromHome made or read a key on a home with none")
	}
	master, err := keys.MasterKeyFile(home) // what host.Start makes
	if err != nil {
		t.Fatal(err)
	}
	k, err := KeyFromHome(home)
	if err != nil {
		t.Fatal(err)
	}
	d, err := DeriveKey(master)
	if err != nil || d.Hex() != k.Hex() {
		t.Fatalf("DeriveKey %v %v", d, err)
	}
	again, _ := KeyFromHome(home)
	if again.Hex() != k.Hex() {
		t.Fatal("a second KeyFromHome read another key")
	}
	pub := hex.EncodeToString(k.PubKey().Compressed())
	ks, err := keys.Master(master, "", 0) // "": each instance's key by its handle, as the host derives it
	if err != nil {
		t.Fatal(err)
	}
	iw, err := ks.Wallet(handle)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := iw.GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "")
	if hex.EncodeToString(id.PublicKey.Compressed()) == pub {
		t.Fatal("the certifier key is the instance's key")
	}
	if _, err := DeriveKey(nil); err == nil {
		t.Fatal("DeriveKey(nil)")
	}
	node, modules := nodeClients(t)
	out := runHarness(t, node, modules, "http://127.0.0.1:1", map[string]any{"mode": "key", "master": master.Hex()})
	if out.Certifier != pub {
		t.Fatalf("@bsv/sdk derives %s, Go %s", out.Certifier, pub)
	}
	t.Logf("the certifier of the test home: %s (= @bsv/sdk's KeyDeriver)", pub)
}

// A stock wallet registers and gets 200: the certificate verifies, its certifier is the manifest's key
// (this service's); resolve serves the resolver's copy; with a 1sat-sdk checkout the stock toolbox
// Wallet acquires it.
func TestRegister(t *testing.T) {
	oneSat := oneSatDir(t)
	v := newEnv(t, opts{})
	a := newKey(t)
	out := v.harness(map[string]any{"mode": "register", "a": a.Hex(), "name": "alice", "expect": 200, "oneSat": oneSat})
	if out.Manifest != hex.EncodeToString(v.svc.PublicKey().Compressed()) || out.Manifest != hex.EncodeToString(v.key.PubKey().Compressed()) {
		t.Fatalf("the manifest publishes %s, the service signs with %x", out.Manifest, v.svc.PublicKey().Compressed())
	}
	if out.Serial == "" || out.Serial != out.Resolved {
		t.Fatalf("serials: answered %q, resolved %q", out.Serial, out.Resolved)
	}
	if oneSat == "" {
		t.Run("toolbox", func(t *testing.T) {
			t.Skip("SKEIN_1SAT_SDK_DIR is not set: the stock toolbox Wallet's acquireCertificate is not run")
		})
	} else if !strings.HasPrefix(out.Toolbox, "@bsv/wallet-toolbox ") {
		t.Fatalf("toolbox: %q", out.Toolbox)
	} else {
		t.Logf("acquired by the stock %s (1sat-sdk's StorageBunSqlite on node:sqlite)", out.Toolbox)
	}
	if c := v.rows(CertifiedFact); len(c) != 1 || len(v.rows("onboard/certificate/alice")) != 1 {
		t.Fatalf("%d certified facts", len(c))
	}
	if hs := v.handIns(); len(hs) != 1 || hs[0].status != 200 {
		t.Fatalf("hand-ins: %+v", hs)
	}
}

// Two issues of one handle and two of two others at once: each answered with its own serial;
// onboard/certified follows onboard/issue, place for place.
func TestTwoInFlight(t *testing.T) {
	v := newEnv(t, opts{})
	out := v.harness(map[string]any{"mode": "inflight", "a": newKey(t).Hex()})
	if len(out.Serials) != 4 {
		t.Fatalf("serials %v", out.Serials)
	}
	issues, certified := v.rows(IssueFact), v.rows(CertifiedFact)
	if len(issues) != 4 || len(certified) != 4 {
		t.Fatalf("%d issues, %d certified", len(issues), len(certified))
	}
	for i := range issues {
		if certified[i].rec["issue"] != issues[i].id || certified[i].rec["place"].(map[string]any)["s"] != issues[i].place["s"] {
			t.Fatalf("certified %d: %v; issue %s %v", i, certified[i].rec, issues[i].id, issues[i].place)
		}
	}
}

// A host restarted between a registration's commit and its issue: the service's start scan certifies
// the pending issue with no new notice; a third start certifies nothing more.
func TestRestart(t *testing.T) {
	_, _ = nodeClients(t)
	v1 := newEnv(t, opts{noStart: true, answerWait: time.Second})
	a := newKey(t)
	v1.harness(map[string]any{"mode": "register", "a": a.Hex(), "name": "alice", "expect": 202})
	if len(v1.rows(IssueFact)) != 1 || len(v1.rows(CertifiedFact)) != 0 || len(v1.handIns()) != 0 {
		t.Fatal("before the restart: want one issue, nothing certified, no hand-in")
	}
	v1.stop()

	v2 := newEnv(t, opts{home: v1.home})
	await(t, 10*time.Second, "the pending issue certified after the restart", func() bool { return len(v2.rows(CertifiedFact)) == 1 })
	out := v2.harness(map[string]any{"mode": "resolve", "a": a.Hex(), "name": "alice"})
	if out.Resolved == "" {
		t.Fatal("no serial resolved")
	}
	v2.stop()

	v3 := newEnv(t, opts{home: v1.home})
	time.Sleep(500 * time.Millisecond)
	if n := len(v3.rows(CertifiedFact)); n != 1 || len(v3.handIns()) != 0 {
		t.Fatalf("a third start: %d certified, %d hand-ins", n, len(v3.handIns()))
	}
}

// An issue already certified, handed in again (its follower's marker reset): the app's 409
// ERR_CERTIFIED, taken as done; nothing new.
func TestAlreadyCertified(t *testing.T) {
	v := newEnv(t, opts{})
	v.harness(map[string]any{"mode": "register", "a": newKey(t).Hex(), "name": "alice", "expect": 200})
	v.svc.mu.Lock()
	f := v.svc.followers[handle]
	v.svc.mu.Unlock()
	await(t, 5*time.Second, "the follower at rest", func() bool {
		v.svc.mu.Lock()
		defer v.svc.mu.Unlock()
		return !f.running
	})
	v.svc.mu.Lock()
	f.marker = nil // read by its own loop only; the loop is at rest
	v.svc.wakeLocked(f)
	v.svc.mu.Unlock()
	await(t, 5*time.Second, "the re-sent issue answered", func() bool { return len(v.handIns()) == 2 })
	if h := v.handIns()[1]; h.status != 409 || h.code != "ERR_CERTIFIED" {
		t.Fatalf("the second hand-in: %+v", h)
	}
	await(t, 5*time.Second, "the follower at rest again", func() bool {
		v.svc.mu.Lock()
		defer v.svc.mu.Unlock()
		return !f.running
	})
	if len(v.rows(CertifiedFact)) != 1 || f.marker == nil {
		t.Fatalf("after: %d certified, marker %v", len(v.rows(CertifiedFact)), f.marker)
	}
}

// The certifier key not granted onboard.certifier: the hand-in is refused 403 (the kernel's role
// gate), once per wake, never skipped; the registration waits (202).
func TestNotGranted(t *testing.T) {
	v := newEnv(t, opts{noGrant: true, answerWait: time.Second})
	v.harness(map[string]any{"mode": "register", "a": newKey(t).Hex(), "name": "alice", "expect": 202, "noManifest": true})
	await(t, 5*time.Second, "the refused hand-in", func() bool { return len(v.handIns()) >= 1 })
	time.Sleep(500 * time.Millisecond)
	hs := v.handIns()
	if len(hs) != 1 || hs[0].status != 403 {
		t.Fatalf("hand-ins: %+v (want one 403)", hs)
	}
	if len(v.rows(CertifiedFact)) != 0 {
		t.Fatal("certified with no grant")
	}
	// The next wake retries from the same marker.
	v.svc.Notices(handle, []pool.Notice{{Op: "failed"}})
	await(t, 5*time.Second, "the retry", func() bool { return len(v.handIns()) == 2 })
	if h := v.handIns()[1]; h.status != 403 {
		t.Fatalf("the retry: %+v", h)
	}
}

// An issue whose emit notice never reached the service: a `failed` notice re-drains the instance and
// certifies it.
func TestFailedNotice(t *testing.T) {
	drop := func(s *Service) func(string, []pool.Notice) {
		return func(hd string, ns []pool.Notice) {
			var kept []pool.Notice
			for _, n := range ns {
				if n.Op != "emit" {
					kept = append(kept, n)
				}
			}
			s.Notices(hd, kept)
		}
	}
	v := newEnv(t, opts{notices: drop, answerWait: time.Second})
	a := newKey(t)
	v.harness(map[string]any{"mode": "register", "a": a.Hex(), "name": "alice", "expect": 202})
	time.Sleep(300 * time.Millisecond)
	if len(v.handIns()) != 0 {
		t.Fatal("handed in with no notice")
	}
	v.svc.Notices(handle, []pool.Notice{{Op: "failed"}})
	await(t, 5*time.Second, "certified after the failed notice", func() bool { return len(v.rows(CertifiedFact)) == 1 })
	v.harness(map[string]any{"mode": "resolve", "a": a.Hex(), "name": "alice"})
}

// The hook: another fact, another handle, a notice before Start or after Close wakes nothing and
// never blocks; Close is idempotent; Start after Close fails.
func TestNotices(t *testing.T) {
	emit := func(address string) pool.Notice {
		v, _ := dagcbor.Encode(map[string]any{"message": map[string]any{"event": address}, "body": []byte{}, "transport": "", "address": address})
		return pool.Notice{Op: "emit", V: v}
	}
	s := New(Config{})
	if err := s.Start(nil, newKey(t)); err == nil {
		t.Fatal("Start with no host")
	}
	s.Notices(handle, []pool.Notice{emit(IssueFact), {Op: "failed"}}) // before Start
	if len(s.followers) != 0 {
		t.Fatal("a follower before Start")
	}
	v := newEnv(t, opts{})
	v.svc.Notices("other", []pool.Notice{emit("onboard/handle/x"), {Op: "failed"}})
	v.svc.Notices(handle, []pool.Notice{emit("messagebox/in/x/y")})
	time.Sleep(200 * time.Millisecond)
	v.svc.mu.Lock()
	_, other := v.svc.followers["other"]
	v.svc.mu.Unlock()
	if other || len(v.handIns()) != 0 {
		t.Fatal("woken by a notice that is not its")
	}
	v.svc.Close()
	v.svc.Close()
	v.svc.Notices(handle, []pool.Notice{emit(IssueFact)})
	if err := v.svc.Start(v.h, v.key); err == nil {
		t.Fatal("Start after Close")
	}
	if len(v.handIns()) != 0 {
		t.Fatal("a hand-in after Close")
	}
}
