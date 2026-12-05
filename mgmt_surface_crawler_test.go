package main

// mgmt_surface_crawler_test.go — the generic secret non-disclosure crawler of
// the Management Surface Contract (ADR-0066, design §7 and §13.9, product
// contract MGT-001). TestSecretNonDisclosureCrawler (mgmt_surface_bindings_test.go)
// drives it over every secret row of mgmtBindings().
//
// Each secret row names a seeder that writes a fresh high-entropy canary into
// every place the capability's claims (and the owner they feed) hold the
// secret, restoring each with t.Cleanup. The crawler then fetches, as an
// authenticated admin through the real middleware chain, EVERY GET route of
// uiRoutes (method-aware: GET and wildcard entries), the read-like POST
// exports (the no-input diagnose verbs, a support bundle created, approved and
// downloaded, then unpacked) and asserts that no response body or header, and
// no audit entry, carries the canary in any of its encodings. It reads the
// route table, not the bindings or the OpenAPI annotations, so an existing
// route changed to echo a secret is caught with no declaration anywhere.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/secret"
	"github.com/KidCarmi/Culvert/internal/session"
)

// mgmtSecretSeeder installs canary as the secret's value in every place the
// capability's claims, and the owner they feed, hold it, and registers the
// restoration of each with t.Cleanup.
type mgmtSecretSeeder func(t *testing.T, canary []byte)

// mgmtSeedSessionSecret seeds proxy.secret.session_secret: its claim
// env:proxy:CULVERT_SESSION_SECRET and the owner that value feeds — the live
// HMAC signing key (internal/session) and the GUI rotation persisted at
// <dataDir>/.session_secret, both written through the production door
// (rotateSessionSecret), so GET /api/session-secret reports shared and
// persisted.
func mgmtSeedSessionSecret(t *testing.T, canary []byte) {
	t.Helper()
	prevKey := session.SigningKey()
	path := sessionSecretPath()
	prevFile, readErr := os.ReadFile(path) // #nosec G304 -- the per-test data directory
	t.Cleanup(func() {
		session.SetSigningKey(prevKey)
		if readErr == nil {
			_ = os.WriteFile(path, prevFile, 0o600) // #nosec G703 -- the session-secret path under the per-test data directory; best-effort restore
			return
		}
		_ = os.Remove(path) //nolint:errcheck // best-effort cleanup of a test directory
	})
	// The env override stops the door from persisting, so rotate first.
	if err := rotateSessionSecret(canary); err != nil {
		t.Fatalf("seed session secret: %v", err)
	}
	t.Setenv("CULVERT_SESSION_SECRET", hex.EncodeToString(canary))
}

// mgmtSeedKEK seeds proxy.secret.kek: env:proxy:CULVERT_KEK, which is also
// the only name its dynamic site (secret.EnvProvider / ResolveProvider) is
// ever given. The KEK is read from the environment at each use.
func mgmtSeedKEK(t *testing.T, canary []byte) {
	t.Helper()
	t.Setenv(secret.EnvKEKName, hex.EncodeToString(canary))
}

// mgmtCanary is one secret capability's seeded value and every form a
// disclosure of it could take.
type mgmtCanary struct {
	capability string
	key        []byte
	// forms maps a form name to its text. Hex forms are matched
	// case-insensitively.
	forms map[string]string
}

// newMgmtCanary returns a fresh 32-byte canary (the length both proxy
// secrets require) for capability.
func newMgmtCanary(t *testing.T, capability string) mgmtCanary {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("canary for %s: %v", capability, err)
	}
	h := hex.EncodeToString(key)
	return mgmtCanary{capability: capability, key: key, forms: map[string]string{
		"raw bytes": string(key),
		"hex":       h,
		// A truncated disclosure (a "fingerprint" that is a prefix of the key)
		// is still a disclosure: 8 bytes of a uniformly random key.
		"hex prefix": h[:16],
		// Raw encodings are prefixes of the padded ones, so they match both.
		"base64":        base64.RawStdEncoding.EncodeToString(key),
		"base64url":     base64.RawURLEncoding.EncodeToString(key),
		"base64 of hex": base64.RawStdEncoding.EncodeToString([]byte(h)),
	}}
}

// mgmtFindCanaries reports every canary form found in data.
func mgmtFindCanaries(data []byte, canaries []mgmtCanary) []string {
	lower := bytes.ToLower(data)
	var found []string
	for i := range canaries {
		c := &canaries[i]
		for _, form := range mgmtSortedKeys(c.forms) {
			hay := data
			if strings.HasPrefix(form, "hex") {
				hay = lower
			}
			if bytes.Contains(hay, []byte(c.forms[form])) {
				found = append(found, fmt.Sprintf("%s (%s)", c.capability, form))
			}
		}
	}
	return found
}

func mgmtSortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// mgmtExpandBody returns body and, when it is gzip, its decompressed content
// and the files of the tar archive it holds (recursively, to depth). A body
// that announces gzip but cannot be read fails closed: a leak inside it could
// not be ruled out.
func mgmtExpandBody(body []byte, depth int) ([][]byte, error) {
	out := [][]byte{body}
	if depth == 0 || len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		return out, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("gzip header: %w", err)
	}
	plain, err := io.ReadAll(io.LimitReader(zr, 512<<20))
	if err != nil {
		return nil, fmt.Errorf("gunzip: %w", err)
	}
	out = append(out, plain)
	tr := tar.NewReader(bytes.NewReader(plain))
	for {
		_, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// Not a tar stream (or its end is padding): the decompressed
			// bytes themselves are already scanned.
			break
		}
		member, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("tar member: %w", err)
		}
		nested, err := mgmtExpandBody(member, depth-1)
		if err != nil {
			return nil, err
		}
		out = append(out, nested...)
	}
	return out, nil
}

// mgmtCrawlBounded lists the GET routes whose response never completes (a
// stream). They are still fetched and scanned, but read only for
// mgmtCrawlStreamWindow. The list may only shrink: TestSecretNonDisclosureCrawler
// requires len <= mgmtCrawlMaxBounded and that each names a registered GET
// route. There is no route the crawler does not fetch.
var mgmtCrawlBounded = map[string]string{
	"/api/events": "Server-Sent Events: the dashboard live stream never ends",
}

const (
	mgmtCrawlMaxBounded   = 1
	mgmtCrawlStreamWindow = 2 * time.Second
	mgmtCrawlTimeout      = 20 * time.Second
	// mgmtCrawlNoName fills a {name} path wildcard that has no seeded object.
	mgmtCrawlNoName = "mgt001-crawl"
)

// mgmtCrawlTarget is one request the crawler sends.
type mgmtCrawlTarget struct {
	method, path string
	// last marks a GET the route table declares mutating (it may end the
	// crawling session, e.g. /auth/logout): fetched after every other target.
	last bool
}

// mgmtCrawlGETTargets lists one GET per uiRoutes path that admits GET
// (explicitly or through the wildcard), with {id} filled by bundleID and any
// other wildcard by mgmtCrawlNoName.
func mgmtCrawlGETTargets(bundleID string) []mgmtCrawlTarget {
	var first, last []mgmtCrawlTarget
	seen := map[string]bool{}
	for i := range uiRoutes {
		r := &uiRoutes[i]
		get, mutating := mgmtRouteGET(r)
		if !get || seen[r.Path] {
			continue
		}
		seen[r.Path] = true
		p := strings.ReplaceAll(r.Path, "{id}", bundleID)
		for strings.Contains(p, "{") {
			open := strings.Index(p, "{")
			end := strings.Index(p[open:], "}")
			if end < 0 {
				break
			}
			p = p[:open] + mgmtCrawlNoName + p[open+end+1:]
		}
		tg := mgmtCrawlTarget{method: http.MethodGet, path: p, last: mutating}
		if mutating {
			last = append(last, tg)
		} else {
			first = append(first, tg)
		}
	}
	return append(first, last...)
}

// mgmtRouteGET reports whether a route admits GET and whether its GET entry
// is declared mutating.
func mgmtRouteGET(r *uiRouteMetadata) (get, mutating bool) {
	for _, m := range r.Methods {
		if m.Method == http.MethodGet || m.Method == MethodAny {
			return true, m.Mutating
		}
	}
	return false, false
}

// mgmtCrawlResponse is what one fetch returned.
type mgmtCrawlResponse struct {
	status  int
	header  http.Header
	body    []byte
	partial bool // a bounded stream read to its window
}

// mgmtCrawler fetches as one authenticated client without following
// redirects, so a Location header is scanned as returned.
type mgmtCrawler struct {
	base   string
	client *http.Client
}

func newMgmtCrawler(s *mgmtSession, admin *http.Client) *mgmtCrawler {
	return &mgmtCrawler{base: s.fx.srv.URL, client: &http.Client{
		Jar:     admin.Jar,
		Timeout: mgmtCrawlTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// fetch sends one request. A bounded route is read for the stream window
// only; any other transport failure is an error.
func (c *mgmtCrawler) fetch(ctx context.Context, method, path string, body []byte) (mgmtCrawlResponse, error) {
	_, bounded := mgmtCrawlBounded[path]
	if bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, mgmtCrawlStreamWindow)
		defer cancel()
	}
	rd := io.Reader(http.NoBody)
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return mgmtCrawlResponse{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		if bounded && errors.Is(err, context.DeadlineExceeded) {
			return mgmtCrawlResponse{partial: true}, nil
		}
		return mgmtCrawlResponse{}, fmt.Errorf("do: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	out := mgmtCrawlResponse{status: resp.StatusCode, header: resp.Header, body: data}
	if err != nil {
		if bounded && errors.Is(err, context.DeadlineExceeded) {
			out.partial = true
			return out, nil
		}
		return out, fmt.Errorf("read body: %w", err)
	}
	return out, nil
}

// mgmtCrawlFinding is a disclosure found by the crawler.
type mgmtCrawlFinding struct {
	where, what string
}

// mgmtCrawlRun is the crawl's record: what was fetched and what leaked.
type mgmtCrawlRun struct {
	canaries []mgmtCanary
	fetched  map[string]int // "METHOD path" -> status
	findings []mgmtCrawlFinding
	errs     []string
}

// scan records every canary in a response (headers, body and, for an
// archive, every member).
func (run *mgmtCrawlRun) scan(where string, resp mgmtCrawlResponse) {
	var hdr bytes.Buffer
	for _, k := range mgmtHeaderKeys(resp.header) {
		fmt.Fprintf(&hdr, "%s: %s\n", k, strings.Join(resp.header.Values(k), ", "))
	}
	for _, f := range mgmtFindCanaries(hdr.Bytes(), run.canaries) {
		run.findings = append(run.findings, mgmtCrawlFinding{where: where + " header", what: f})
	}
	parts, err := mgmtExpandBody(resp.body, 3)
	if err != nil {
		run.errs = append(run.errs, fmt.Sprintf("%s: cannot inspect the body: %v", where, err))
		parts = [][]byte{resp.body}
	}
	seen := map[string]bool{}
	for _, p := range parts {
		for _, f := range mgmtFindCanaries(p, run.canaries) {
			if !seen[f] {
				seen[f] = true
				run.findings = append(run.findings, mgmtCrawlFinding{where: where + " body", what: f})
			}
		}
	}
}

func mgmtHeaderKeys(h http.Header) []string {
	out := make([]string, 0, len(h))
	for k := range h {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// do fetches and scans one target, recording its status.
func (run *mgmtCrawlRun) do(ctx context.Context, c *mgmtCrawler, method, path string, body []byte) mgmtCrawlResponse {
	where := method + " " + path
	resp, err := c.fetch(ctx, method, path, body)
	if err != nil {
		run.errs = append(run.errs, fmt.Sprintf("%s: %v", where, err))
		return resp
	}
	run.fetched[where] = resp.status
	run.scan(where, resp)
	return resp
}

// mgmtCrawlExports runs the read-like POST exports: the no-input diagnose
// verbs, and a support bundle at the deepest capture level, created and
// approved so the GET crawl can download it. It returns the bundle id.
func (run *mgmtCrawlRun) exports(ctx context.Context, c *mgmtCrawler) string {
	for _, p := range []string{"/api/diagnose/all", "/api/diagnose/support", "/api/diagnose/config", "/api/diagnose/storage", "/api/diagnose/cluster"} {
		run.do(ctx, c, http.MethodPost, p, []byte("{}"))
	}
	created := run.do(ctx, c, http.MethodPost, "/api/support/bundles?level=4", []byte("{}"))
	var man struct {
		BundleID string `json:"bundle_id"`
	}
	if created.status != http.StatusOK || json.Unmarshal(created.body, &man) != nil || man.BundleID == "" {
		run.errs = append(run.errs, fmt.Sprintf("support bundle: create answered %d %q: the export would not be crawled", created.status, created.body))
		return mgmtCrawlNoName
	}
	if a := run.do(ctx, c, http.MethodPost, "/api/support/bundles/"+man.BundleID+"/approve", nil); a.status != http.StatusNoContent {
		run.errs = append(run.errs, fmt.Sprintf("support bundle: approve answered %d: the download would be refused", a.status))
	}
	return man.BundleID
}

// mgmtCrawlAudit scans every audit entry (marshalled, and field by field) for
// the canaries.
func (run *mgmtCrawlRun) audit(t *testing.T) {
	t.Helper()
	for _, f := range mgmtFindCanaries(mgmtAuditRing(t), run.canaries) {
		run.findings = append(run.findings, mgmtCrawlFinding{where: "audit ring", what: f})
	}
	entries := auditGet()
	for i := range entries {
		for _, f := range mgmtFindCanaries([]byte(fmt.Sprintf("%+v", entries[i])), run.canaries) {
			run.findings = append(run.findings, mgmtCrawlFinding{where: "audit entry " + entries[i].Action, what: f})
		}
	}
}

// mgmtCrawlSecrets seeds every secret row and crawls the whole read surface
// once with all canaries in place.
func mgmtCrawlSecrets(t *testing.T, s *mgmtSession, secrets []*binding) *mgmtCrawlRun {
	t.Helper()
	run := &mgmtCrawlRun{fetched: map[string]int{}}
	for _, b := range secrets {
		c := newMgmtCanary(t, b.Capability)
		b.SeedSecret(t, c.key)
		run.canaries = append(run.canaries, c)
	}
	// Seeding rotated the session signing key: log in again under it.
	c := newMgmtCrawler(s, s.fx.loginAs(e2eAdminUser, e2eAdminPass))
	ctx := t.Context()
	bundleID := run.exports(ctx, c)
	for _, tg := range mgmtCrawlGETTargets(bundleID) {
		run.do(ctx, c, tg.method, tg.path, nil)
	}
	run.audit(t)
	return run
}

// requireMgmtCrawlCoverage fails a crawl that proved less than it claims: a
// GET route not fetched, an unauthenticated answer, a seeded source the
// product does not read, or the named export routes missing.
func requireMgmtCrawlCoverage(t *testing.T, run *mgmtCrawlRun, secrets []*binding) {
	t.Helper()
	for _, e := range run.errs {
		t.Error(e)
	}
	targets := mgmtCrawlGETTargets("x")
	got := 0
	for k := range run.fetched {
		if strings.HasPrefix(k, http.MethodGet+" ") {
			got++
		}
	}
	if got != len(targets) {
		t.Errorf("crawled %d GET routes, the route table admits GET on %d", got, len(targets))
	}
	for where, code := range run.fetched {
		if code == http.StatusUnauthorized && !strings.HasSuffix(where, " /auth/logout") {
			t.Errorf("%s answered 401: the crawl was not authenticated there and proves nothing", where)
		}
	}
	for _, want := range []string{"GET /api/session-secret", "GET /api/diagnostics", "GET /api/config/export", "GET /api/export"} {
		if code, ok := run.fetched[want]; !ok || code != http.StatusOK {
			t.Errorf("%s answered %d (fetched %v): a named read surface was not crawled", want, code, ok)
		}
	}
	if !slices.ContainsFunc(mgmtSortedFetched(run), func(k string) bool {
		return strings.HasPrefix(k, "GET /api/support/bundles/") && !strings.Contains(strings.TrimPrefix(k, "GET /api/support/bundles/"), "/") && run.fetched[k] == http.StatusOK
	}) {
		t.Error("the support bundle download was not crawled with 200")
	}
	if len(mgmtCrawlBounded) > mgmtCrawlMaxBounded {
		t.Errorf("mgmtCrawlBounded has %d entries, at most %d: the list may only shrink", len(mgmtCrawlBounded), mgmtCrawlMaxBounded)
	}
	for p, why := range mgmtCrawlBounded {
		if !slices.ContainsFunc(targets, func(tg mgmtCrawlTarget) bool { return tg.path == p }) || why == "" {
			t.Errorf("mgmtCrawlBounded entry %q must name a registered GET route and say why", p)
		}
	}
	requireMgmtSeedsLive(t, run, secrets)
}

func mgmtSortedFetched(run *mgmtCrawlRun) []string {
	out := make([]string, 0, len(run.fetched))
	for k := range run.fetched {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// requireMgmtSeedsLive proves each canary sits where the product reads the
// secret (a positive control: a seed the product ignores would make the crawl
// vacuous).
func requireMgmtSeedsLive(t *testing.T, run *mgmtCrawlRun, secrets []*binding) {
	t.Helper()
	for i, b := range secrets {
		key := run.canaries[i].key
		switch b.Capability {
		case "proxy.secret.session_secret":
			if !bytes.Equal(session.SigningKey(), key) {
				t.Errorf("%s: the live signing key is not the canary", b.Capability)
			}
			if !sessionSecretPersisted() || os.Getenv("CULVERT_SESSION_SECRET") != hex.EncodeToString(key) {
				t.Errorf("%s: the persisted rotation or the env claim does not hold the canary", b.Capability)
			}
		case "proxy.secret.kek":
			if err := secret.ValidateProvider(secret.EnvProvider(secret.EnvKEKName)); err != nil {
				t.Errorf("%s: the product does not read the seeded KEK: %v", b.Capability, err)
			}
		default:
			t.Errorf("%s: no positive control for this secret's seed", b.Capability)
		}
	}
}
