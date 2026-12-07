package certify

// The test environment: an in-process gohost host with the onboard app over this
// repository's zig-out/dist/onboard (after `zig build dist`), its image's root rows, the certifier's
// grant (or none), the service beside the front on one httptest server; the Node clients
// (testdata/register.mjs) at the instance's own host name.
//
// SKEIN_NODE_MODULES: a node_modules holding @bsv/sdk (unset: the tests that need Node SKIP; set but
// unusable: FAIL). SKEIN_1SAT_SDK_DIR: a 1sat-sdk checkout, used read only, whose stock
// @bsv/wallet-toolbox Wallet acquires the certificate (unset: that part SKIPS; unusable: FAIL).

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/ipfs/go-cid"

	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/pool"
)

const handle = "accounts"

// repo: this repository's root.
func repo(t *testing.T) string {
	t.Helper()
	r, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// appCopy: zig-out/dist/onboard copied, its config.onboard for the test deployment (its domain
// `domain`, "" → localhost); FAILS when the dist is missing.
func appCopy(t *testing.T, domain string) string {
	t.Helper()
	dist := filepath.Join(repo(t), "zig-out", "dist", "onboard")
	if _, err := os.Stat(filepath.Join(dist, "etc", "app.json")); err != nil {
		t.Fatalf("no zig-out/dist/onboard in %s (run `zig build dist` there): %v", repo(t), err)
	}
	app := filepath.Join(t.TempDir(), "onboard")
	if err := os.CopyFS(app, os.DirFS(dist)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(app, "etc", "app.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if domain == "" {
		domain = "localhost"
	}
	m["config"] = map[string]any{"onboard": map[string]any{"domain": domain, "origin": "http://accounts.localhost",
		"messagebox": "http://accounts.localhost/messagebox", "name": "test host"}}
	b, _ = json.MarshalIndent(m, "", "  ")
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return app
}

// image: this repository's image (the kernel's rows, the app's root rows) over the app copy, with
// `certifier` granted onboard.certifier ("" : no grant), the app's domain `domain` ("" → localhost).
func image(t *testing.T, certifier, domain string) string {
	t.Helper()
	img := filepath.Join(repo(t), "image", "etc")
	routes, err := os.ReadFile(filepath.Join(img, "routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(img, "apps.json"))
	if err != nil {
		t.Fatal(err)
	}
	var apps struct{ Routes []any }
	if err := json.Unmarshal(b, &apps); err != nil || len(apps.Routes) == 0 {
		t.Fatalf("image/etc/apps.json: no routes (%v)", err)
	}
	cfg := map[string]any{}
	if certifier != "" {
		cfg["grants"] = map[string]any{"onboard.certifier": []string{certifier}}
	}
	dir := filepath.Join(t.TempDir(), "img")
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	c, _ := json.Marshal(cfg)
	a, _ := json.Marshal(map[string]any{"install": []string{appCopy(t, domain)}, "routes": apps.Routes})
	for f, v := range map[string][]byte{"routes.json": routes, "config.json": c, "apps.json": a} {
		if err := os.WriteFile(filepath.Join(dir, "etc", f), v, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// tmpRoot: TMPDIR, or /var/tmp (/tmp is a RAM disk here and the store is on disk).
func tmpRoot() string {
	if d := os.Getenv("TMPDIR"); d != "" {
		return d
	}
	return "/var/tmp"
}

type env struct {
	t     *testing.T
	home  string
	h     *host.Host
	key   *ec.PrivateKey
	svc   *Service
	ts    *httptest.Server
	port  string
	once  sync.Once
	mu    sync.Mutex
	hands []handInSeen // every hand-in attempt (the test hook)
}

type handInSeen struct {
	handle string
	status int
	code   string
	at     time.Time
}

type opts struct {
	home       string        // "" → a new one (removed at the end)
	noGrant    bool          // the image grants no key onboard.certifier
	noStart    bool          // the service is not started (its hook ignores everything)
	answerWait time.Duration // the front's; 0 → its default
	domain     string        // the app's config.onboard.domain; "" → localhost
	// notices wraps the service's hook (nil: the service's own).
	notices func(s *Service) func(string, []pool.Notice)
}

func newEnv(t *testing.T, o opts) *env {
	t.Helper()
	home := o.home
	if home == "" {
		d, err := os.MkdirTemp(tmpRoot(), "certify-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(d) })
		home = d
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := New(Config{Log: log, Retry: 50 * time.Millisecond})
	v := &env{t: t, home: home, svc: svc}
	svc.onHandIn = func(hd string, status int, code string) {
		v.mu.Lock()
		v.hands = append(v.hands, handInSeen{hd, status, code, time.Now()})
		v.mu.Unlock()
	}
	hook := svc.Notices
	if o.notices != nil {
		hook = o.notices(svc)
	}
	h, err := host.Start(context.Background(), host.Config{Home: home, Network: host.Regtest, Notices: hook, AnswerWait: o.answerWait, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	v.h = h
	key, err := KeyFromHome(home) // after host.Start: the host's own master.key
	if err != nil {
		t.Fatal(err)
	}
	v.key = key
	// the program's own logic: its instance started when made, else made (it runs)
	if made, err := h.Maker().Made(handle); err != nil {
		t.Fatal(err)
	} else if made {
		if err := h.StartInstance(context.Background(), handle); err != nil {
			t.Fatal(err)
		}
	} else {
		grant := hex.EncodeToString(key.PubKey().Compressed())
		if o.noGrant {
			grant = ""
		}
		if _, err := h.Maker().Create(context.Background(), handle, image(t, grant, o.domain)); err != nil {
			t.Fatal(err)
		}
	}
	if !o.noStart {
		if err := svc.Start(h, key); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("/", h.Front())
	v.ts = httptest.NewServer(mux)
	_, v.port, _ = net.SplitHostPort(strings.TrimPrefix(v.ts.URL, "http://"))
	t.Cleanup(v.stop)
	return v
}

// stop: the stop order of a product: the service; the front's waits; the HTTP server; the host. Once.
func (v *env) stop() {
	v.once.Do(func() {
		v.svc.Close()
		v.h.Front().Stopping()
		v.ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := v.h.Stop(ctx); err != nil {
			v.t.Errorf("stop: %v", err)
		}
	})
}

func (v *env) handIns() []handInSeen {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]handInSeen(nil), v.hands...)
}

// erow: one `events` row.
type erow struct {
	place map[string]any
	id    cid.Cid
	rec   map[string]any
}

// rows: the instance's facts under name, oldest first.
func (v *env) rows(name string) []erow {
	v.t.Helper()
	var out []erow
	err := v.h.Pool().View(context.Background(), handle, func(c *pool.Call) error {
		r, err := c.Op("events", map[string]any{"name": name})
		if err != nil {
			return err
		}
		if r.Error != "" {
			return fmt.Errorf("events: %s", r.Error)
		}
		x, err := r.Value()
		if err != nil {
			return err
		}
		for _, y := range x.([]any) {
			m := y.(map[string]any)
			out = append(out, erow{place: m["place"].(map[string]any), id: m["cid"].(cid.Cid), rec: m["record"].(map[string]any)})
		}
		return nil
	})
	if err != nil {
		v.t.Fatal(err)
	}
	return out
}

// await: until cond, at most d.
func await(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for !cond() {
		if time.Now().After(end) {
			t.Fatalf("not within %v: %s", d, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ------------------------------------------------------------------ the Node clients

// nodeClients: node and SKEIN_NODE_MODULES — or skip / fail.
func nodeClients(t *testing.T) (node, modules string) {
	t.Helper()
	modules = os.Getenv("SKEIN_NODE_MODULES")
	if modules == "" {
		t.Skip("SKEIN_NODE_MODULES is not set: set it to a node_modules directory holding @bsv/sdk to run this test")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("SKEIN_NODE_MODULES=%s but no node on PATH: %v", modules, err)
	}
	if _, err := os.Stat(filepath.Join(modules, "@bsv", "sdk", "package.json")); err != nil {
		t.Fatalf("SKEIN_NODE_MODULES=%s: no @bsv/sdk there: %v", modules, err)
	}
	return node, modules
}

// oneSatDir: SKEIN_1SAT_SDK_DIR ("" when unset: the toolbox part skips), checked.
func oneSatDir(t *testing.T) string {
	t.Helper()
	d := os.Getenv("SKEIN_1SAT_SDK_DIR")
	if d == "" {
		return ""
	}
	wn := filepath.Join(d, "packages", "wallet-node")
	for _, p := range []string{filepath.Join("dist", "storage-bun-sqlite.js"), filepath.Join("node_modules", "@bsv", "wallet-toolbox", "package.json"), filepath.Join("node_modules", "@bsv", "sdk", "package.json")} {
		if _, err := os.Stat(filepath.Join(wn, p)); err != nil {
			t.Fatalf("SKEIN_1SAT_SDK_DIR=%s: no packages/wallet-node/%s there: %v", d, p, err)
		}
	}
	return d
}

type harnessOut struct {
	Mode, Manifest, Serial, Resolved, Toolbox, Certifier string
	Serials                                              []string
}

// harness: testdata/register.mjs against the instance's own host name.
func (v *env) harness(cfg map[string]any) harnessOut {
	v.t.Helper()
	node, modules := nodeClients(v.t)
	return runHarness(v.t, node, modules, "http://"+handle+".localhost:"+v.port, cfg)
}

func runHarness(t *testing.T, node, modules, origin string, cfg map[string]any) harnessOut {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c, _ := json.Marshal(cfg)
	cmd := exec.CommandContext(ctx, node, filepath.Join("testdata", "register.mjs"), origin, modules, string(c))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatalf("the harness (%v): %v\n%s", cfg["mode"], err, stderr.String())
	}
	var out harnessOut
	if err := json.Unmarshal(stdout, &out); err != nil {
		t.Fatalf("the harness said %q: %v\n%s", stdout, err, stderr.String())
	}
	return out
}
