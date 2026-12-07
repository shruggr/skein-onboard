// Package certify is the host's BRC-169 certifier for the onboard app: a host-side service beside the
// front of a gohost host. It signs the handle certificates of the registrations the onboard app
// decided; it decides nothing.
//
//   - The app's register step emits an `onboard/issue` fact per issue (skein-onboard etc/app.json;
//     agent-env plans/accounts-next/wp/ON1-build.md). The host's notice hook wakes this service's
//     follower of that instance, which reads `onboard/issue` from its own marker (the event index,
//     not the notice). After a start the marker is the place `latest onboard/certified` names.
//   - Each issue gets both copies of its certificate from go-sdk's auth/certificates: the resolver's
//     (plaintext fields, Certificate.Sign) and the holder's (IssueCertificateForSubject: encrypted
//     fields and the keyring for the subject), signed by the certifier key.
//   - They go back into the instance as a `signed` request to POST /onboard/certified through
//     Front.ServeRecord: the kernel checks the signature and the row's role (onboard.certifier) admits
//     only the granted key; the app checks the copies name the issue and emits the certificate facts,
//     which resume the waiting registration (its HTTP answer).
//
// The certifier key is the host master key's BRC-42 child [2, "skein provider"], key ID "certifier",
// counterparty self — the derivation of the released host (src/host/signer.ts certifierKey) — so a
// host keeping its master.key keeps its certifier and every certificate it issued. Its public key is
// what the instance's image grants the role onboard.certifier and what the app's manifest publishes.
package certify

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/keys"
)

// The certifier key's derivation from the master key: [2, KeyProtocol], key ID KeyID, counterparty self.
const (
	KeyProtocol = "skein provider"
	KeyID       = "certifier"
)

// The onboard app's names (skein-onboard etc/app.json; wp/ON1-build.md "THE CONTRACT AS BUILT").
const (
	App           = "onboard"
	IssueFact     = "onboard/issue"
	CertifiedFact = "onboard/certified"
	CertifiedPath = "/onboard/certified"
	// HandleType: BRC-169 §4.5, base64(SHA-256("metanet-handles handle certificate v1")).
	HandleType = "XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8="
)

// Back-off of a transient failure (a 5xx, the host stopping): the first wait, doubling to the most.
const (
	DefaultRetry = time.Second
	MaxRetry     = 30 * time.Second
)

// Config of a Service.
type Config struct {
	Log   *slog.Logger  // nil → slog.Default()
	Retry time.Duration // the first back-off after a transient failure; 0 → DefaultRetry
}

// DeriveKey: the certifier key of a host whose master key is master.
func DeriveKey(master *ec.PrivateKey) (*ec.PrivateKey, error) {
	if master == nil {
		return nil, errors.New("certify: no master key")
	}
	return wallet.NewKeyDeriver(master).DerivePrivateKey(
		wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: KeyProtocol},
		KeyID, wallet.Counterparty{Type: wallet.CounterpartyTypeSelf})
}

// KeyFromHome: the certifier key of the host whose home is home — its master.key (<home>/master.key,
// the file host.Start reads or makes: gohost keys.MasterKeyFile) read by keys.ReadKeyFile, which never
// makes one. Call it AFTER host.Start: on a fresh home the host makes master.key itself. A home holding
// a master.key and no store (a key brought in, e.g. the released host's, copied) starts on that key and
// makes its store, so its certifier is the released host's.
func KeyFromHome(home string) (*ec.PrivateKey, error) {
	master, err := keys.ReadKeyFile(filepath.Join(home, "master.key"))
	if err != nil {
		return nil, err
	}
	return DeriveKey(master)
}

// Service: see the package comment. Safe for concurrent use.
type Service struct {
	c   Config
	log *slog.Logger
	w   *wallet.CompletedProtoWallet // set by Start
	pub *ec.PublicKey                // set by Start

	ctx    context.Context // every loop's and every hand-in's; cancelled by Close
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu        sync.Mutex
	h         *host.Host // set by Start
	closed    bool
	followers map[string]*follower

	// Test hooks (nil in use): every hand-in attempt; the answer seen.
	onHandIn func(handle string, status int, code string)
}

// New: a Service that does nothing until Start. Its Notices is given to host.Config before
// host.Start: notices before Start are ignored (Start's scan covers what they named).
func New(c Config) *Service {
	if c.Retry <= 0 {
		c.Retry = DefaultRetry
	}
	log := c.Log
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{c: c, log: log, ctx: ctx, cancel: cancel, followers: map[string]*follower{}}
}

// PublicKey: the certifier's public key (nil before Start) — what the instance's image grants
// onboard.certifier (etc/config.json {"grants": {"onboard.certifier": ["<hex>"]}}) and the app's
// manifest publishes.
func (s *Service) PublicKey() *ec.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pub
}

// Start: the service over h, signing with key (KeyFromHome(home), after host.Start), and the start
// scan: every instance the host runs holding the onboard app gets its follower, woken, so an issue left
// from before a restart is certified with no new notice (one the host starts later: NoticeStarted).
func (s *Service) Start(h *host.Host, key *ec.PrivateKey) error {
	if h == nil {
		return errors.New("certify: no host")
	}
	if key == nil {
		return errors.New("certify: no certifier key (KeyFromHome)")
	}
	w, err := wallet.NewCompletedProtoWallet(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("certify: closed")
	}
	if s.h != nil {
		return errors.New("certify: started already")
	}
	s.w, s.pub = w, key.PubKey()
	s.h = h
	for _, in := range h.Instances() {
		for _, a := range in.Apps {
			if a == App {
				s.wakeLocked(s.followerLocked(in.Handle))
				break
			}
		}
	}
	return nil
}

// Close: no follower woken again, every retry timer stopped, every running loop finished (no
// ServeRecord after Close returns). Call it before Front().Stopping(), the HTTP server's shutdown and
// Host.Stop.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for _, f := range s.followers {
		if f.timer != nil {
			f.timer.Stop()
		}
	}
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}
