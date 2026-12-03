package certify

// The import: registrations a host's certifier certified before this host existed (the released host
// on the same master key, hence the same certifier key), filed into an instance's onboard app as they
// are, so the certificates their holders keep stay the ones in use.
//
// Input: a JSON array of BRC-169 resolutions (`GET /.well-known/metanet-handles/resolve` answers), of
// which each answer's handle, identityKey, certificate and — when present — profile are read.
//
//  1. Every answer is checked here first, with go-sdk (auth/certificates Certificate.Verify): the
//     certificate's signature verifies, its certifier is this host's certifier key, its subject is the
//     answer's identityKey, its text is exactly the text go-sdk reads back (so what is filed is what
//     verified), no handle twice, and a profile is the app's signed form ([1, "metanet handles
//     profile"], key ID "1"). One answer failing: NOTHING is handed in.
//  2. Then each answer is handed in as a `signed` request from the certifier key to POST
//     /onboard/imported through Front.ServeRecord (the kernel checks the signature; the row's role
//     onboard.certifier the key; the app checks the certificate's shape, its handle and domain, and that
//     its certifier is the sender, and files the binding, the key's fact and the certificate fact). An
//     answer imported before is refused 409 ERR_IMPORTED by the app, nothing written: skipped.
//  3. An answer carrying a profile, once its registration is in (imported or skipped): when the
//     instance's resolution of the handle has no profile, the old record and signature are handed, as
//     they are, to the EXISTING POST /onboard/profile (role user), whose own check verifies the holder's
//     signature. A handle that has a profile here keeps it.
//
// Run it on a home whose host is stopped (host.Start in the same process): the store is the host's.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"

	"github.com/bsv-blockchain/go-sdk/auth/certificates"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/front"
	"github.com/shruggr/skein/gohost/host"
)

// The onboard app's import and profile rows (skein-onboard etc/app.json).
const (
	ImportedPath = "/onboard/imported"
	ProfilePath  = "/onboard/profile"
	ResolvePath  = "/onboard/resolve"
	// The profile's signed form (skein-onboard src/main.zig PROFILE_PROTOCOL, PROFILE_KEY_ID).
	ProfileProtocol = "metanet handles profile"
	ProfileKeyID    = "1"
)

// ErrNotHandedIn: an answer of the file did not pass the checks; nothing was handed in.
var ErrNotHandedIn = errors.New("certify: an answer did not verify: nothing was handed in")

// The outcomes of one answer.
const (
	Imported   = "imported"      // filed now
	Skipped    = "skipped"       // filed before (the app's 409 ERR_IMPORTED)
	Accepted   = "accepted"      // committed, the answer not seen in the answer wait (202): run again to see
	Refused    = "refused"       // by the app (Status, Code, Reason), or by the checks here (Status 0)
	NotHanded  = "not handed in" // passed the checks here; another answer did not
	ProfileNew = "carried"       // the old profile handed to /onboard/profile and taken
	ProfileOwn = "kept"          // the handle has a profile here already: not handed in
)

// Answer: one resolution as the import reads it.
type Answer struct {
	Handle      string
	IdentityKey string
	Certificate map[string]any // the resolver's copy, text, exactly as the old host served it
	Profile     *Profile       // nil: the answer carries none
}

// Profile: the holder's signed profile as a resolution carries it (BRC-169, skein #104).
type Profile struct {
	Record     string `json:"record"`    // base64 of the DAG-CBOR record
	Signature  string `json:"signature"` // hex DER
	ProtocolID []any  `json:"protocolID"`
	KeyID      string `json:"keyID"`
}

// Result: what became of one answer.
type Result struct {
	Handle, IdentityKey string
	Outcome             string // Imported, Skipped, Accepted, Refused, NotHanded
	Status              int    // the app's answer (0: refused by the checks here, or not handed in)
	Code, Reason        string
	Serial              string // the certificate's serial number
	Profile             string // "" (none in the answer), ProfileNew, ProfileOwn, or "not carried: …"
}

// ParseAnswers: the import file, a JSON array of resolutions.
func ParseAnswers(data []byte) ([]Answer, error) {
	var raw []struct {
		Handle      string          `json:"handle"`
		IdentityKey string          `json:"identityKey"`
		Certificate map[string]any  `json:"certificate"`
		Profile     json.RawMessage `json:"profile"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&raw); err != nil {
		return nil, fmt.Errorf("the import file is not a JSON array of resolutions: %w", err)
	}
	if d.More() {
		return nil, errors.New("the import file holds more than one JSON value")
	}
	out := make([]Answer, 0, len(raw))
	for i, r := range raw {
		a := Answer{Handle: r.Handle, IdentityKey: r.IdentityKey, Certificate: r.Certificate}
		if len(r.Profile) > 0 && string(r.Profile) != "null" {
			a.Profile = &Profile{}
			if err := json.Unmarshal(r.Profile, a.Profile); err != nil {
				return nil, fmt.Errorf("answer %d (%q): profile: %w", i, r.Handle, err)
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// text: a certificate field as text, or "".
func text(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// Verify: why an answer may not be handed in by the certifier whose public key is certifier ("" when
// it may): the go-sdk checks of the package comment, step 1.
func Verify(ctx context.Context, a Answer, certifier *ec.PublicKey) string {
	c := a.Certificate
	if a.Handle == "" || a.IdentityKey == "" || c == nil {
		return "not a resolution {handle, identityKey, certificate}"
	}
	if text(c, "subject") != a.IdentityKey {
		return "certificate.subject is not the identityKey"
	}
	subject, err := ec.PublicKeyFromString(text(c, "subject"))
	if err != nil {
		return "certificate.subject: " + err.Error()
	}
	by, err := ec.PublicKeyFromString(text(c, "certifier"))
	if err != nil {
		return "certificate.certifier: " + err.Error()
	}
	if !by.IsEqual(certifier) {
		return fmt.Sprintf("certificate.certifier %s is not this host's certifier %s", text(c, "certifier"), hex.EncodeToString(certifier.Compressed()))
	}
	out, err := transaction.OutpointFromString(text(c, "revocationOutpoint"))
	if err != nil {
		return "certificate.revocationOutpoint: " + err.Error()
	}
	sig, err := hex.DecodeString(text(c, "signature"))
	if err != nil {
		return "certificate.signature: not hex"
	}
	fm, _ := c["fields"].(map[string]any)
	fields := map[wallet.CertificateFieldNameUnder50Bytes]wallet.StringBase64{}
	for k, v := range fm {
		s, ok := v.(string)
		if !ok {
			return "certificate.fields." + k + ": not text"
		}
		fields[wallet.CertificateFieldNameUnder50Bytes(k)] = wallet.StringBase64(s)
	}
	cert := certificates.NewCertificate(wallet.StringBase64(text(c, "type")), wallet.StringBase64(text(c, "serialNumber")),
		*subject, *by, out, fields, sig)
	if err := cert.Verify(ctx); err != nil {
		return "the certificate's signature does not verify: " + err.Error()
	}
	// What is filed is the text that verified: go-sdk's reading of it, written back, is the same text.
	if !reflect.DeepEqual(certMap(cert), map[string]any(c)) {
		return "the certificate's text is not the form go-sdk writes (another spelling of a key, the outpoint or the signature, or a field that is not a certificate's)"
	}
	if p := a.Profile; p != nil {
		if len(p.ProtocolID) != 2 || fmt.Sprint(p.ProtocolID[0]) != "1" || p.ProtocolID[1] != ProfileProtocol || p.KeyID != ProfileKeyID {
			return fmt.Sprintf("profile: signed under %v key %q, not [1, %q] key %q", p.ProtocolID, p.KeyID, ProfileProtocol, ProfileKeyID)
		}
		if p.Record == "" || p.Signature == "" {
			return "profile: want {record, signature}"
		}
	}
	return ""
}

// Import: the answers filed into the onboard app of instance on h, by the certifier key: the package
// comment. One Result per answer, in order. ErrNotHandedIn: an answer did not pass the checks here
// (its Result says why; nothing was handed in). Another error: the host stopped answering (the Results
// so far are returned; run again: what is in is skipped).
func Import(ctx context.Context, h *host.Host, key *ec.PrivateKey, instance string, answers []Answer) ([]Result, error) {
	pub := key.PubKey()
	w, err := wallet.NewCompletedProtoWallet(key)
	if err != nil {
		return nil, err
	}
	res := make([]Result, len(answers))
	seen := map[string]bool{}
	bad := false
	for i, a := range answers {
		res[i] = Result{Handle: a.Handle, IdentityKey: a.IdentityKey, Serial: text(a.Certificate, "serialNumber"), Outcome: NotHanded}
		why := Verify(ctx, a, pub)
		if why == "" && seen[a.Handle] {
			why = "the handle is in the file twice"
		}
		seen[a.Handle] = true
		if why != "" {
			res[i].Outcome, res[i].Reason, bad = Refused, why, true
		}
	}
	if bad {
		return res, ErrNotHandedIn
	}
	for i, a := range answers {
		r := &res[i]
		body, err := dagcbor.Encode(map[string]any{"handle": a.Handle, "identityKey": a.IdentityKey, "certificate": a.Certificate})
		if err != nil {
			return res[:i], err
		}
		status, _, code, desc, err := handIn(ctx, h, w, pub, instance, front.Record{Method: http.MethodPost, Path: ImportedPath,
			Headers: map[string]string{"content-type": "application/cbor"}, Body: body})
		if err != nil {
			return res[:i], err
		}
		r.Status, r.Code, r.Reason = status, code, desc
		switch {
		case status == http.StatusOK:
			r.Outcome = Imported
		case status == http.StatusAccepted:
			r.Outcome = Accepted
		case status == http.StatusConflict && code == "ERR_IMPORTED":
			r.Outcome, r.Reason = Skipped, "imported already"
		default:
			r.Outcome = Refused
			continue
		}
		if a.Profile == nil {
			continue
		}
		if r.Profile, err = carryProfile(ctx, h, w, pub, instance, a); err != nil {
			return res[:i+1], err
		}
	}
	return res, nil
}

// carryProfile: the answer's profile handed to /onboard/profile unchanged, unless the instance's
// resolution of the handle has one already.
func carryProfile(ctx context.Context, h *host.Host, w *wallet.CompletedProtoWallet, pub *ec.PublicKey, instance string, a Answer) (string, error) {
	status, body, _, _, err := serve(ctx, h, instance, front.Record{Method: http.MethodGet, Path: ResolvePath, Query: "?handle=" + url.QueryEscape(a.Handle)})
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return fmt.Sprintf("not carried: the resolution here answered %d", status), nil
	}
	var here struct {
		Profile any `json:"profile"`
	}
	if json.Unmarshal(body, &here) != nil {
		return "not carried: the resolution here is not JSON", nil
	}
	if here.Profile != nil {
		return ProfileOwn, nil
	}
	pb, err := json.Marshal(map[string]string{"handle": a.Handle, "record": a.Profile.Record, "signature": a.Profile.Signature})
	if err != nil {
		return "", err
	}
	status, _, code, desc, err := handIn(ctx, h, w, pub, instance, front.Record{Method: http.MethodPost, Path: ProfilePath,
		Headers: map[string]string{"content-type": "application/json"}, Body: pb})
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return fmt.Sprintf("not carried: %d %s %s", status, code, desc), nil
	}
	return ProfileNew, nil
}
