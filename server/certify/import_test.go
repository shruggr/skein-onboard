package certify

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/auth/certificates"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/shruggr/skein/gohost/dagcbor"
)

// oldMainnet: testdata/old-mainnet.json — the released mainnet host's public answers, saved when it
// was stopped (3 Dec 2026, mainnet-export-20261203175126): `answers`, its resolution of each of its
// eight handles (answers.json, the import file itself), and `manifest`, its manifest.json.
type oldMainnet struct {
	Answers  json.RawMessage
	Manifest struct {
		Metanet struct {
			Trust struct{ PublicKey string }
		}
	}
}

func readOld(t *testing.T) (oldMainnet, []Answer) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "old-mainnet.json"))
	if err != nil {
		t.Fatal(err)
	}
	var o oldMainnet
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	as, err := ParseAnswers(o.Answers)
	if err != nil {
		t.Fatal(err)
	}
	return o, as
}

const oldCertifier = "030e95ac0b7d11ba94bd5297dd5b3f68023c5f91d726df29b85cdaaa83465053ef"

// The released mainnet host's export, the file the mainnet import takes: each of its eight
// certificates verifies with go-sdk against the key its manifest publishes and passes every check of
// the import; its two profiles are in the app's signed form and verify. A flipped byte, another
// certifier, another identity key, another spelling of a key do not pass.
func TestVerifyOldMainnet(t *testing.T) {
	o, as := readOld(t)
	if o.Manifest.Metanet.Trust.PublicKey != oldCertifier || len(as) != 8 {
		t.Fatalf("the saved export: trust %s, %d answers", o.Manifest.Metanet.Trust.PublicKey, len(as))
	}
	cert, _ := ec.PublicKeyFromString(oldCertifier)
	anyone, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypeAnyone})
	if err != nil {
		t.Fatal(err)
	}
	var profiles []string
	for _, a := range as {
		if why := Verify(context.Background(), a, cert); why != "" {
			t.Fatalf("%s: %s", a.Handle, why)
		}
		if a.Profile == nil {
			continue
		}
		profiles = append(profiles, a.Handle)
		rec, _ := base64.StdEncoding.DecodeString(a.Profile.Record)
		der, _ := hex.DecodeString(a.Profile.Signature)
		sig, err := ec.ParseSignature(der)
		if err != nil {
			t.Fatal(err)
		}
		k, _ := ec.PublicKeyFromString(a.IdentityKey)
		r, err := anyone.VerifySignature(context.Background(), wallet.VerifySignatureArgs{EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: ProfileProtocol}, KeyID: ProfileKeyID,
			Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: k}}, Data: rec, Signature: sig}, "")
		if err != nil || !r.Valid {
			t.Fatalf("%s's old profile does not verify under [1, %q] key %q: %v", a.Handle, ProfileProtocol, ProfileKeyID, err)
		}
	}
	if strings.Join(profiles, " ") != "donkey firesat" {
		t.Fatalf("profiles: %v", profiles)
	}
	var a Answer
	for _, x := range as {
		if x.Handle == "shruggr" {
			a = x
		}
	}
	if why := Verify(context.Background(), a, newKey(t).PubKey()); !strings.Contains(why, "not this host's certifier") {
		t.Fatalf("another host's key: %q", why)
	}
	flip := clone(a)
	sig := []byte(text(flip.Certificate, "signature"))
	if sig[20] == '0' { // another hex digit
		sig[20] = '1'
	} else {
		sig[20] = '0'
	}
	flip.Certificate["signature"] = string(sig)
	if why := Verify(context.Background(), flip, cert); !strings.Contains(why, "does not verify") {
		t.Fatalf("a flipped byte: %q", why)
	}
	other := clone(a)
	other.IdentityKey = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
	if why := Verify(context.Background(), other, cert); !strings.Contains(why, "not the identityKey") {
		t.Fatalf("another identity key: %q", why)
	}
	upper := clone(a)
	upper.Certificate["subject"] = strings.ToUpper(text(a.Certificate, "subject"))
	upper.IdentityKey = text(upper.Certificate, "subject")
	if why := Verify(context.Background(), upper, cert); !strings.Contains(why, "not the form go-sdk writes") {
		t.Fatalf("another spelling of the subject: %q", why)
	}
}

func clone(a Answer) Answer {
	c := map[string]any{}
	for k, v := range a.Certificate {
		c[k] = v
	}
	a.Certificate = c
	return a
}

// issued: a resolution as the released host answered it — the resolver's copy of a handle
// certificate for subject, signed by the certifier key `by` (go-sdk Certificate.Sign, as the released
// host signed with @bsv/sdk), its fields base64 of handle and domain.
func issued(t *testing.T, by *ec.PrivateKey, subject *ec.PublicKey, handle, domain string) Answer {
	t.Helper()
	w, err := wallet.NewCompletedProtoWallet(by)
	if err != nil {
		t.Fatal(err)
	}
	serial := make([]byte, 32)
	copy(serial, handle)
	b64 := func(s string) wallet.StringBase64 {
		return wallet.StringBase64(base64.StdEncoding.EncodeToString([]byte(s)))
	}
	c := certificates.NewCertificate(HandleType, wallet.StringBase64(base64.StdEncoding.EncodeToString(serial)), *subject, *by.PubKey(), &transaction.Outpoint{},
		map[wallet.CertificateFieldNameUnder50Bytes]wallet.StringBase64{"handle": b64(handle), "domain": b64(domain)}, nil)
	if err := c.Sign(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	// Through JSON, as the file carries it.
	j, _ := json.Marshal(map[string]any{"handle": handle, "identityKey": hex.EncodeToString(subject.Compressed()), "certificate": certMap(c)})
	as, err := ParseAnswers([]byte("[" + string(j) + "]"))
	if err != nil {
		t.Fatal(err)
	}
	return as[0]
}

// profiled: a's answer carrying the holder's signed profile {domain} (the app's form).
func profiled(t *testing.T, a Answer, holder *ec.PrivateKey, domain string) Answer {
	t.Helper()
	rec, err := dagcbor.Encode(map[string]any{"domain": domain})
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.NewCompletedProtoWallet(holder)
	if err != nil {
		t.Fatal(err)
	}
	s, err := w.CreateSignature(context.Background(), wallet.CreateSignatureArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: ProfileProtocol}, KeyID: ProfileKeyID,
		Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeAnyone}}, Data: rec}, "")
	if err != nil {
		t.Fatal(err)
	}
	a.Profile = &Profile{Record: base64.StdEncoding.EncodeToString(rec), Signature: hex.EncodeToString(s.Signature.Serialize()),
		ProtocolID: []any{float64(1), ProfileProtocol}, KeyID: ProfileKeyID}
	return a
}

// get: a public read at the instance's host name.
func (v *env) get(t *testing.T, path string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, v.ts.URL+path, nil)
	req.Host = handle + ".localhost"
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	json.Unmarshal(b, &m)
	return r.StatusCode, m
}

func outcomes(rs []Result) string {
	var s []string
	for _, r := range rs {
		x := r.Handle + ":" + r.Outcome
		if r.Profile != "" {
			x += "/" + r.Profile
		}
		s = append(s, x)
	}
	return strings.Join(s, " ")
}

// The import on an in-process host: registrations "issued before" by this host's certifier key are
// filed as they are — resolve answers the same certificate, search lists them, the profile carried
// through the existing profile row — no issue, nothing certified, no hand-in by the certifier service;
// again: skipped, nothing written; a file with one bad certificate hands nothing in; another host's
// certificate is refused before the hand-in; the app's own refusals (another domain, a handle taken).
func TestImport(t *testing.T) {
	v := newEnv(t, opts{})
	ctx := context.Background()
	ak, bk := newKey(t), newKey(t)
	alice := profiled(t, issued(t, v.key, ak.PubKey(), "alice", "localhost"), ak, "localhost")
	bob := issued(t, v.key, bk.PubKey(), "bob", "localhost")

	rs, err := Import(ctx, v.h, v.key, handle, []Answer{alice, bob})
	if err != nil {
		t.Fatalf("%v: %s", err, outcomes(rs))
	}
	if got := outcomes(rs); got != "alice:imported/carried bob:imported" {
		t.Fatalf("outcomes %s (%+v)", got, rs)
	}
	for _, a := range []Answer{alice, bob} {
		st, m := v.get(t, "/.well-known/metanet-handles/resolve?handle="+a.Handle)
		if st != 200 || m["identityKey"] != a.IdentityKey || !reflect.DeepEqual(m["certificate"], map[string]any(a.Certificate)) {
			t.Fatalf("resolve %s: %d %v", a.Handle, st, m)
		}
		if m["messagebox"] != "http://accounts.localhost/messagebox" {
			t.Fatalf("resolve %s: messagebox %v", a.Handle, m["messagebox"])
		}
	}
	if _, m := v.get(t, "/.well-known/metanet-handles/resolve?handle=alice"); m["profile"].(map[string]any)["record"] != alice.Profile.Record ||
		m["profile"].(map[string]any)["signature"] != alice.Profile.Signature {
		t.Fatalf("alice's profile: %v", m["profile"])
	}
	if _, m := v.get(t, "/.well-known/metanet-handles/search?q="); len(m["results"].([]any)) != 2 {
		t.Fatalf("search: %v", m)
	}
	count := func() map[string]int {
		return map[string]int{"issue": len(v.rows(IssueFact)), "certified": len(v.rows(CertifiedFact)),
			"alice": len(v.rows("onboard/handle/alice")), "key": len(v.rows("onboard/key/" + alice.IdentityKey)),
			"cert": len(v.rows("onboard/certificate/alice")), "profile": len(v.rows("onboard/profile/alice"))}
	}
	if c := count(); !reflect.DeepEqual(c, map[string]int{"issue": 0, "certified": 0, "alice": 1, "key": 1, "cert": 1, "profile": 1}) {
		t.Fatalf("facts %v", c)
	}
	if rec := v.rows("onboard/certificate/alice")[0].rec; rec["issue"] != nil || rec["holder"] != nil || rec["binding"] != v.rows("onboard/handle/alice")[0].id {
		t.Fatalf("the certificate fact %v", rec)
	}
	if hs := v.handIns(); len(hs) != 0 {
		t.Fatalf("the certifier service handed in %+v", hs)
	}

	// Again: skipped, the profile kept, nothing written.
	before := count()
	rs, err = Import(ctx, v.h, v.key, handle, []Answer{alice, bob})
	if err != nil || outcomes(rs) != "alice:skipped/kept bob:skipped" {
		t.Fatalf("again: %v %s", err, outcomes(rs))
	}
	if c := count(); !reflect.DeepEqual(c, before) {
		t.Fatalf("again wrote: %v → %v", before, c)
	}

	// One bad certificate in a file: nothing handed in.
	ck, dk := newKey(t), newKey(t)
	carol := issued(t, v.key, ck.PubKey(), "carol", "localhost")
	dave := clone(issued(t, v.key, dk.PubKey(), "dave", "localhost"))
	sig := []byte(text(dave.Certificate, "signature"))
	if sig[len(sig)-3] == '0' { // another hex digit
		sig[len(sig)-3] = '1'
	} else {
		sig[len(sig)-3] = '0'
	}
	dave.Certificate["signature"] = string(sig)
	rs, err = Import(ctx, v.h, v.key, handle, []Answer{carol, dave})
	if !errors.Is(err, ErrNotHandedIn) || rs[0].Outcome != NotHanded || rs[1].Outcome != Refused || !strings.Contains(rs[1].Reason, "does not verify") {
		t.Fatalf("a bad certificate: %v %+v", err, rs)
	}
	if len(v.rows("onboard/handle/carol")) != 0 {
		t.Fatal("carol was handed in beside a bad certificate")
	}
	// A certificate another key issued (valid): refused before the hand-in.
	rs, err = Import(ctx, v.h, v.key, handle, []Answer{issued(t, newKey(t), ck.PubKey(), "carol", "localhost")})
	if !errors.Is(err, ErrNotHandedIn) || !strings.Contains(rs[0].Reason, "not this host's certifier") {
		t.Fatalf("another certifier: %v %+v", err, rs)
	}
	// The handle twice in one file.
	if rs, err = Import(ctx, v.h, v.key, handle, []Answer{carol, carol}); !errors.Is(err, ErrNotHandedIn) || !strings.Contains(rs[1].Reason, "twice") {
		t.Fatalf("twice: %v %+v", err, rs)
	}
	// The app's refusals: a certificate of another domain (it verifies; the app refuses it), a handle
	// held by another key, a key holding another handle.
	rs, err = Import(ctx, v.h, v.key, handle, []Answer{issued(t, v.key, ck.PubKey(), "carol", "example.com"),
		issued(t, v.key, ck.PubKey(), "alice", "localhost"), issued(t, v.key, ak.PubKey(), "alice2", "localhost")})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"400 ERR_CERTIFICATE", "409 ERR_HANDLE_TAKEN", "409 ERR_KEY_HAS_HANDLE"} {
		if got := itoa(rs[i].Status) + " " + rs[i].Code; rs[i].Outcome != Refused || got != want {
			t.Fatalf("%d: want %s, got %+v", i, want, rs[i])
		}
	}
	if len(v.rows("onboard/handle/carol")) != 0 || len(v.rows("onboard/handle/alice2")) != 0 {
		t.Fatal("a refused import wrote")
	}
	// carol, alone and sound, is imported.
	if rs, err = Import(ctx, v.h, v.key, handle, []Answer{carol}); err != nil || outcomes(rs) != "carol:imported" {
		t.Fatalf("carol: %v %s", err, outcomes(rs))
	}
	// After the imports, a registration is certified as before (the certifier's marker untouched).
	t.Run("register after", func(t *testing.T) {
		if os.Getenv("SKEIN_NODE_MODULES") == "" {
			t.Skip("SKEIN_NODE_MODULES is not set: the registration after the import is not run")
		}
		v.harness(map[string]any{"mode": "register", "a": newKey(t).Hex(), "name": "erin", "expect": 200})
		if hs := v.handIns(); len(hs) != 1 || hs[0].status != 200 || len(v.rows(IssueFact)) != 1 || len(v.rows(CertifiedFact)) != 1 {
			t.Fatalf("hand-ins %+v; %d issues, %d certified", hs, len(v.rows(IssueFact)), len(v.rows(CertifiedFact)))
		}
	})
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// The two old mainnet profiles (donkey, firesat), exactly as the released host served them, taken by the existing
// profile row of an instance whose domain is 1sat.app: their handles imported (certificates for their
// real keys, issued here by the test's certifier), the records and signatures handed in unchanged;
// resolve serves them byte for byte.
func TestImportOldProfiles(t *testing.T) {
	_, old := readOld(t)
	v := newEnv(t, opts{domain: "1sat.app"})
	var as []Answer
	for _, o := range old {
		if o.Profile == nil {
			continue
		}
		k, err := ec.PublicKeyFromString(o.IdentityKey)
		if err != nil {
			t.Fatal(err)
		}
		a := issued(t, v.key, k, o.Handle, "1sat.app")
		a.Profile = o.Profile
		as = append(as, a)
	}
	rs, err := Import(context.Background(), v.h, v.key, handle, as)
	if err != nil || outcomes(rs) != "donkey:imported/carried firesat:imported/carried" {
		t.Fatalf("%v %s %+v", err, outcomes(rs), rs)
	}
	for _, a := range as {
		_, m := v.get(t, "/.well-known/metanet-handles/resolve?handle="+a.Handle+"@1sat.app")
		got, _ := m["profile"].(map[string]any)
		want := map[string]any{"record": a.Profile.Record, "signature": a.Profile.Signature, "protocolID": a.Profile.ProtocolID, "keyID": a.Profile.KeyID}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: profile %v, want %v (the old host's)", a.Handle, got, want)
		}
	}
}
