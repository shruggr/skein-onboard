package certify

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/bsv-blockchain/go-sdk/auth/certificates"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/front"
)

// issue: one onboard/issue row certified and handed in; caughtUp when it is done (certified now, or
// before), else how the drain ends.
func (s *Service) issue(handle string, r row) outcome {
	body, err := s.body(s.ctx, r)
	if err != nil {
		// The issue record is not one the app writes (or go-sdk failed): never skipped; logged.
		s.log.Error("certify: an issue not certified", "handle", handle, "issue", r.id.String(), "error", err)
		return stopped
	}
	status, code, desc, err := s.handIn(handle, body)
	if s.onHandIn != nil {
		s.onHandIn(handle, status, code)
	}
	if err != nil {
		if s.ctx.Err() == nil {
			s.log.Warn("certify: a certificate not handed in", "handle", handle, "issue", r.id.String(), "error", err)
		}
		return transient
	}
	switch {
	case status == http.StatusOK, status == http.StatusAccepted:
		// 200: admitted, committed, the registration resumed. 202: committed, its processing left to the
		// next writer (a processing lost is issued again after a restart: the marker comes from
		// `latest onboard/certified`).
		return caughtUp
	case status == http.StatusConflict && code == "ERR_CERTIFIED":
		return caughtUp
	case status == http.StatusNotFound && code == "ERR_NO_INSTANCE":
		s.log.Warn("certify: the instance is gone", "handle", handle)
		return gone
	case status == http.StatusForbidden:
		s.log.Error("certify: the certifier key is not granted onboard.certifier in this instance; grant it, and the next registration (or a restart) certifies what waits",
			"handle", handle, "key", hex.EncodeToString(s.pub.Compressed()), "code", code, "description", desc)
		return stopped
	case status >= 500:
		s.log.Warn("certify: the host could not take a certificate now; retrying", "handle", handle, "status", status, "code", code, "description", desc)
		return transient
	default:
		s.log.Error("certify: a certificate refused", "handle", handle, "issue", r.id.String(), "status", status, "code", code, "description", desc)
		return stopped
	}
}

// certMap: a certificate as the app takes it (wp/ON1-build.md "The certified request"): text keys hex,
// the outpoint as text, the fields as text.
func certMap(c *certificates.Certificate) map[string]any {
	fs := map[string]any{}
	for k, v := range c.Fields {
		fs[string(k)] = string(v)
	}
	out := ""
	if c.RevocationOutpoint != nil {
		out = c.RevocationOutpoint.String()
	}
	return map[string]any{"type": string(c.Type), "serialNumber": string(c.SerialNumber),
		"subject": hex.EncodeToString(c.Subject.Compressed()), "certifier": hex.EncodeToString(c.Certifier.Compressed()),
		"revocationOutpoint": out, "fields": fs, "signature": hex.EncodeToString(c.Signature)}
}

func noRevocation(string) (*transaction.Outpoint, error) { return &transaction.Outpoint{}, nil }

// body: the certified request's body (dag-cbor) for an issue row: {issue, place, certificate: the
// resolver's copy, holder: {certificate: the holder's copy, keyringForSubject}}, both copies by go-sdk.
func (s *Service) body(ctx context.Context, r row) ([]byte, error) {
	handle, ok1 := r.record["handle"].(string)
	domain, ok2 := r.record["domain"].(string)
	serial, ok3 := r.record["serialNumber"].(string)
	subj, ok4 := r.record["subject"].([]byte)
	if !ok1 || !ok2 || !ok3 || !ok4 || r.record["event"] != IssueFact {
		return nil, errors.New("not an onboard/issue record {handle, domain, serialNumber, subject}")
	}
	subject, err := ec.PublicKeyFromBytes(subj)
	if err != nil {
		return nil, fmt.Errorf("subject: %w", err)
	}
	b64 := func(s string) wallet.StringBase64 {
		return wallet.StringBase64(base64.StdEncoding.EncodeToString([]byte(s)))
	}
	plain := certificates.NewCertificate(HandleType, wallet.StringBase64(serial), *subject, *s.pub, &transaction.Outpoint{},
		map[wallet.CertificateFieldNameUnder50Bytes]wallet.StringBase64{"handle": b64(handle), "domain": b64(domain)}, nil)
	if err := plain.Sign(ctx, s.w); err != nil {
		return nil, fmt.Errorf("the resolver's copy: %w", err)
	}
	holder, err := certificates.IssueCertificateForSubject(ctx, s.w, wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: subject},
		map[string]string{"handle": handle, "domain": domain}, HandleType, noRevocation, serial)
	if err != nil {
		return nil, fmt.Errorf("the holder's copy: %w", err)
	}
	ring := map[string]any{}
	for k, v := range holder.MasterKeyring {
		ring[string(k)] = string(v)
	}
	return dagcbor.Encode(map[string]any{"issue": r.id, "place": r.place, "certificate": certMap(plain),
		"holder": map[string]any{"certificate": certMap(&holder.Certificate), "keyringForSubject": ring}})
}

// handIn: the `signed` request POST /onboard/certified with body, through Front.ServeRecord (the
// kernel checks the signature; the row's role the key): its status and, for a refusal, its code and
// description. An error: nothing was answered (the service closing, the host stopping) or the record
// could not be made.
func (s *Service) handIn(handle string, body []byte) (int, string, string, error) {
	iw, err := s.h.Keys().Wallet(handle)
	if err != nil {
		return 0, "", "", err
	}
	id, err := iw.GetPublicKey(s.ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "")
	if err != nil {
		return 0, "", "", err
	}
	recipient := id.PublicKey.Compressed()
	rec := front.Record{Method: http.MethodPost, Path: CertifiedPath, Headers: map[string]string{"content-type": "application/cbor"}, Body: body}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return 0, "", "", err
	}
	sender := s.pub.Compressed()
	pre, err := dagcbor.Encode(map[string]any{"sender": sender, "recipient": recipient, "nonce": nonce, "payload": rec.Payload()})
	if err != nil {
		return 0, "", "", err
	}
	sig, err := s.w.CreateSignature(s.ctx, wallet.CreateSignatureArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "metanet handles envelope"},
		KeyID:      "send", Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeAnyone}}, Data: pre}, "")
	if err != nil {
		return 0, "", "", err
	}
	if rec.Signature, err = dagcbor.Encode(map[string]any{"scheme": "signed", "sender": sender, "recipient": recipient,
		"nonce": nonce, "signature": sig.Signature.Serialize()}); err != nil {
		return 0, "", "", err
	}
	w := httptest.NewRecorder()
	s.h.Front().ServeRecord(s.ctx, w, handle, 0, rec)
	if w.Body.Len() == 0 && len(w.Header()) == 0 {
		// A done context writes nothing (ServeRecord's contract).
		return 0, "", "", errors.New("no answer (the service closing, or the host stopping)")
	}
	code, desc := refusal(w.Body.Bytes())
	return w.Code, code, desc, nil
}

// refusal: a refusal body's code and description (the host's JSON {status: "error", code,
// description}); "" when it is not one.
func refusal(b []byte) (string, string) {
	var e struct{ Status, Code, Description string }
	if json.Unmarshal(b, &e) != nil || e.Status != "error" {
		return "", ""
	}
	return e.Code, e.Description
}
