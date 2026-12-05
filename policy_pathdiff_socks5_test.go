//go:build policy_pathdiff

package main

// SOCKS5 as an observer of the cross-path policy differential (SWG-901).
//
// With proxy.socks5_policy_mode: enforce, a SOCKS5 CONNECT is decided by the
// same PolicyStore.Evaluate as HTTP and CONNECT (socks5_policy_enforce.go), and
// Evaluate charges the same per-rule hit counters this harness already reads to
// name the deciding rule. So the generated cases of TestPathDiff_Generated are
// asked once more, over a real SOCKS5 listener, and compared with CONNECT — the
// sibling path with the same pre-dispatch gates — and with the independent
// reference on the literal fragment.
//
// It has its OWN baseline (baseline-socks5.json) and fingerprint, so adding it
// changes nothing in the five-path campaign's reviewed baseline, and SOCKS5
// drift is reviewed on its own.
//
// What the SOCKS5 answer is:
//
//	<rule>        reply 0x02 and exactly that rule's hit counter moved
//	-             reply 0x02, no rule hit, and an enforce policy decision was
//	              counted (no match under default deny)
//	refused:sN    reply N and no policy decision: a gate before policy refused
//	na:identity   the request carries an OIDC token identity; RFC 1929 carries
//	              only a password, and SWG-901 refuses token providers on
//	              SOCKS5 by design, so the input is not expressible
//	na:client     the request varies the client address, which needs a real
//	              socket from that address
//	na:unencodable the host does not fit RFC 1928's one-byte DOMAIN length
//	na:unparsable the URL parser refuses the authority, so no client sends it
//
// The reply byte alone cannot tell a policy deny from a pre-policy refusal (both
// are 0x02, "not allowed by ruleset"), hence the decision counter.
//
// Comparison semantics (fixed before the first run):
//
//	socks5-decision-split   SOCKS5 and CONNECT both decide, different rules  asserted 0
//	socks5-oracle-mismatch  SOCKS5 differs from gen.DecidePlain (plain,
//	                        publish strata)                                   asserted 0
//	socks5-refuses-decided  CONNECT decides, SOCKS5 refuses                  baselined
//	socks5-decides-refused  CONNECT refuses, SOCKS5 decides                  baselined
//	na:*                    not comparable                                   counted, baselined

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	gen "github.com/KidCarmi/Culvert/internal/pathdiffgen"
)

// pdSOCKS5 is the SOCKS5 side of the environment.
type pdSOCKS5 struct {
	addr   string
	faulty bool // negative control only: ask about the parent domain
}

func pdSOCKS5Setup(t *testing.T) *pdSOCKS5 {
	t.Helper()
	prev := loadSOCKS5PolicyMode()
	setSOCKS5PolicyMode(socks5PolicyEnforce)
	t.Cleanup(func() { setSOCKS5PolicyMode(prev) })
	ln := startSOCKS5Listener(t)
	return &pdSOCKS5{addr: ln.Addr().String()}
}

func pdSOCKS5EnforceDecisions() int64 {
	var n int64
	for r := range socks5PolicyDecisions[1] {
		for k := range socks5PolicyDecisions[1][r] {
			n += socks5PolicyDecisions[1][r][k].Load()
		}
	}
	return n
}

// pdSOCKS5Target is what a SOCKS5 client sends for the URL authority it was
// given: it parses the authority as a URL (as curl's socks5h:// and every SOCKS
// library does) and sends the host it delivered, with an IP literal as ATYP
// 0x01/0x04 and anything else as a DOMAIN. This is the five-path harness's
// deviation 4 applied to SOCKS5: no client sends "example.com/x" as a SOCKS5
// DOMAIN for the URL http://example.com/x. A missing port is 80, the plain HTTP
// default. ok is false when the URL parser refuses the authority, so no client
// would have connected.
//
// What a hand-built DOMAIN carrying URL syntax ("u@host", "host/x") does is a
// different question with a safety answer, pinned outside this harness by
// TestSOCKS5RawDomainSpelling_NeverReachesABlockedDestination.
func pdSOCKS5Target(authority string) (atyp byte, host string, port uint16, ok bool) {
	if strings.IndexByte(authority, ' ') >= 0 {
		return 0, "", 0, false
	}
	u, err := url.ParseRequestURI("http://" + authority)
	if err != nil {
		return 0, "", 0, false
	}
	host = u.Hostname()
	n, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		n = 80
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Zone() == "" {
		if a.Is4() {
			return socks5ATYPIPv4, host, uint16(n), true
		}
		return socks5ATYPIPv6, host, uint16(n), true
	}
	return socks5ATYPDomain, host, uint16(n), true
}

func (s *pdSOCKS5) ask(t *testing.T, rq *gen.Request) string {
	switch {
	case rq.Identity != nil:
		return "na:identity"
	case rq.RemoteAddr != "":
		return "na:client"
	}
	atyp, host, port, parsed := pdSOCKS5Target(rq.Authority)
	if !parsed {
		return "na:unparsable"
	}
	if s.faulty && atyp == socks5ATYPDomain {
		if i := strings.Index(host, "."); i >= 0 {
			host = host[i+1:]
		}
	}
	if atyp == socks5ATYPDomain && len(host) > 255 {
		return "na:unencodable"
	}
	before, d0 := pdHits(), pdSOCKS5EnforceDecisions()
	code, ok := pdSOCKS5Connect(t, s.addr, atyp, host, port)
	after, d1 := pdHits(), pdSOCKS5EnforceDecisions()
	var hit []string
	for k, v := range after {
		if v != before[k] {
			hit = append(hit, k)
		}
	}
	sort.Strings(hit)
	switch {
	case !ok:
		return "anomaly:no-reply"
	case code == 0x02 && len(hit) == 1:
		return hit[0]
	case code == 0x02 && len(hit) == 0 && d1 > d0:
		return "-"
	case len(hit) == 0 && d1 == d0:
		return fmt.Sprintf("refused:s%d", code)
	default:
		return fmt.Sprintf("anomaly:s%d:%s", code, strings.Join(hit, "+"))
	}
}

// pdSOCKS5Connect runs the no-auth greeting and one CONNECT and returns the
// reply code. ok is false when the server answered nothing (every generated
// rule is Block_Page, so no Drop rule closes without a reply).
func pdSOCKS5Connect(t *testing.T, addr string, atyp byte, host string, port uint16) (byte, bool) {
	t.Helper()
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer conn.Close() //nolint:errcheck // test cleanup
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return 0, false
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil || greet[1] != 0x00 {
		return 0, false
	}
	if _, err := conn.Write(socks5RequestFrame(t, atyp, host, port)); err != nil {
		return 0, false
	}
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, false
	}
	return head[1], true
}

func pdSOCKS5Decides(o string) bool {
	return o != "" && !strings.HasPrefix(o, "refused:") && !strings.HasPrefix(o, "na:") && !strings.HasPrefix(o, "anomaly:")
}

// pdSOCKS5Classify applies the comparison semantics above to one request.
func pdSOCKS5Classify(c *gen.Case, rq *gen.Request, connect, socks string) []string {
	var sigs []string
	shape := pdShape(socks)
	if strings.HasPrefix(socks, "na:") {
		shape = socks
	}
	if strings.HasPrefix(socks, "anomaly:") {
		sigs = append(sigs, "socks5-anomaly|"+c.Stratum+"|"+rq.Tag+"|"+socks)
	}
	cDec, sDec := pdSOCKS5Decides(connect), pdSOCKS5Decides(socks)
	switch {
	case strings.HasPrefix(socks, "na:"):
		sigs = append(sigs, "socks5-not-applicable|"+c.Stratum+"|"+socks)
	case cDec && sDec && connect != socks:
		sigs = append(sigs, "socks5-decision-split|"+c.Stratum+"|"+rq.Tag+"|connect="+pdShape(connect)+" socks5="+shape)
	case cDec && !sDec:
		sigs = append(sigs, "socks5-refuses-decided|"+rq.Tag+"|socks5="+shape)
	case !cDec && sDec:
		sigs = append(sigs, "socks5-decides-refused|"+rq.Tag+"|connect="+pdShape(connect))
	}
	if sDec && pdSOCKS5OracleDisagrees(c, rq, socks) {
		sigs = append(sigs, "socks5-oracle-mismatch|"+c.Stratum)
	}
	return sigs
}

// pdSOCKS5OracleDisagrees compares a deciding SOCKS5 answer with the
// independent reference on the strata where it rules (plain, publish).
func pdSOCKS5OracleDisagrees(c *gen.Case, rq *gen.Request, socks string) bool {
	if c.Stratum != "plain" && c.Stratum != "publish" {
		return false
	}
	want, ok := gen.DecidePlain(gen.ApplyOps(c.Rules, c.Ops), rq.Authority)
	if !ok {
		return false
	}
	if want == "" {
		want = "-"
	}
	return socks != want
}

type pdSOCKS5Report struct {
	Seed        string                    `json:"seed"`
	Scale       float64                   `json:"scale"`
	Generator   string                    `json:"generator"`
	Fingerprint string                    `json:"verifier_fingerprint"`
	Requests    int                       `json:"requests"`
	Compared    int                       `json:"compared_decisions"`
	Signatures  map[string]int            `json:"signatures"`
	ByStratum   map[string]map[string]int `json:"by_stratum"`
}

// pdSOCKS5Run asks every request of cases on CONNECT and SOCKS5 and returns the
// signature counts, the per-stratum SOCKS5 outcome table and how many requests
// both paths decided.
func pdSOCKS5Run(t *testing.T, e *pdEnv, s *pdSOCKS5, cases []gen.Case) (sigs map[string]int, byStratum map[string]map[string]int, compared, requests int) {
	sigs, byStratum = map[string]int{}, map[string]map[string]int{}
	for ci := range cases {
		c := &cases[ci]
		e.publish(c)
		bs := byStratum[c.Stratum]
		if bs == nil {
			bs = map[string]int{}
			byStratum[c.Stratum] = bs
		}
		for i := range c.Requests {
			rq := &c.Requests[i]
			idpRegistry = e.noIdP
			connect := "na:identity"
			if rq.Identity == nil {
				connect = e.wire("CONNECT", rq, "")
			}
			socks := s.ask(t, rq)
			requests++
			bs["requests"]++
			switch {
			case strings.HasPrefix(socks, "na:"):
				bs[socks]++
			case socks == "-":
				bs["nomatch"]++
			case pdSOCKS5Decides(socks):
				bs["match"]++
			default:
				bs["refused"]++
			}
			if pdSOCKS5Decides(connect) && pdSOCKS5Decides(socks) {
				compared++
			}
			for _, sig := range pdSOCKS5Classify(c, rq, connect, socks) {
				sigs[sig]++
			}
		}
	}
	return sigs, byStratum, compared, requests
}

func pdSOCKS5Fingerprint(t *testing.T) string {
	h := sha256.New()
	for _, f := range []string{"policy_pathdiff_socks5_test.go", "internal/pathdiffgen/gen.go", "internal/pathdiffgen/ref.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("fingerprint: %v", err)
		}
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// TestPathDiff_SOCKS5 is the SOCKS5 campaign over the same seed and cases as
// TestPathDiff_Generated.
func TestPathDiff_SOCKS5(t *testing.T) {
	seed, scale := pdEnvOr("PATHDIFF_SEED", "dev"), pdScale()
	e := pdSetup(t)
	s := pdSOCKS5Setup(t)
	start := time.Now()
	sigs, byStratum, compared, requests := pdSOCKS5Run(t, e, s, gen.Generate(seed, scale))

	keys := make([]string, 0, len(sigs))
	for k := range sigs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	t.Logf("seed=%s requests=%d compared-decisions=%d signatures=%d (%.1fs)", seed, requests, compared, len(sigs), time.Since(start).Seconds())
	for _, k := range keys {
		t.Logf("  %5d  %s", sigs[k], k)
	}
	for _, k := range keys {
		if strings.HasPrefix(k, "socks5-decision-split|") || strings.HasPrefix(k, "socks5-oracle-mismatch|") || strings.HasPrefix(k, "socks5-anomaly|") {
			t.Errorf("asserted class occurred %d time(s): %s", sigs[k], k)
		}
	}
	// Anti-vacuity: the comparison must have decided requests on both paths,
	// both matching a rule and matching none.
	if compared*4 < requests {
		t.Errorf("vacuous: only %d of %d requests were decided by both CONNECT and SOCKS5", compared, requests)
	}
	for st, b := range byStratum {
		if b["match"] == 0 && b["na:identity"]+b["na:client"] < b["requests"] {
			t.Errorf("stratum %s: SOCKS5 matched no rule: %v", st, b)
		}
	}

	rep := pdSOCKS5Report{Seed: seed, Scale: scale, Generator: gen.Version, Fingerprint: pdSOCKS5Fingerprint(t),
		Requests: requests, Compared: compared, Signatures: sigs, ByStratum: byStratum}
	if out := os.Getenv("PATHDIFF_SOCKS5_OUT"); out != "" {
		b, _ := json.MarshalIndent(rep, "", " ")
		if err := os.WriteFile(out, b, 0o600); err != nil { //nolint:gosec // G703: report path run.sh passes; test-only
			t.Fatal(err)
		}
	}
	pdSOCKS5CheckBaseline(t, rep)
}

func pdSOCKS5CheckBaseline(t *testing.T, rep pdSOCKS5Report) {
	path := os.Getenv("PATHDIFF_SOCKS5_BASELINE")
	if path == "" {
		return
	}
	if os.Getenv("PATHDIFF_WRITE_BASELINE") == "1" {
		b, _ := json.MarshalIndent(rep, "", " ")
		if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil { //nolint:gosec // G703: the reviewed baseline path run.sh passes; test-only
			t.Fatal(err)
		}
		return
	}
	var base pdSOCKS5Report
	b, err := os.ReadFile(path) //nolint:gosec // G703: the reviewed baseline path run.sh passes; test-only
	if err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if err := json.Unmarshal(b, &base); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if base.Seed != rep.Seed || base.Scale != rep.Scale {
		t.Fatalf("baseline is for seed=%s scale=%g, this run is seed=%s scale=%g", base.Seed, base.Scale, rep.Seed, rep.Scale)
	}
	if base.Fingerprint != rep.Fingerprint {
		t.Errorf("verifier changed (fingerprint %s, baseline %s): re-review and regenerate the baseline", rep.Fingerprint, base.Fingerprint)
	}
	if base.Requests != rep.Requests || base.Compared != rep.Compared {
		t.Errorf("behaviour drift: requests/compared %d/%d, baseline %d/%d", rep.Requests, rep.Compared, base.Requests, base.Compared)
	}
	for k, n := range rep.Signatures {
		if base.Signatures[k] != n {
			t.Errorf("behaviour drift: %q now %d, baseline %d", k, n, base.Signatures[k])
		}
	}
	for k, n := range base.Signatures {
		if _, ok := rep.Signatures[k]; !ok {
			t.Errorf("behaviour drift: %q was %d in the baseline and no longer occurs", k, n)
		}
	}
	pdTableDrift(t, "socks5 outcomes", base.ByStratum, rep.ByStratum)
}

// TestPathDiff_SOCKS5Controls: identical runs agree, and a fault injected into
// the SOCKS5 path (asking about the parent domain) is detected as splits.
func TestPathDiff_SOCKS5Controls(t *testing.T) {
	e := pdSetup(t)
	s := pdSOCKS5Setup(t)
	cases := gen.Generate("control", 0.1)
	a, _, _, _ := pdSOCKS5Run(t, e, s, cases)
	b, _, _, _ := pdSOCKS5Run(t, e, s, cases)
	digest := func(m map[string]int) string {
		ks := make([]string, 0, len(m))
		for k, v := range m {
			ks = append(ks, fmt.Sprintf("%s=%d", k, v))
		}
		sort.Strings(ks)
		return strings.Join(ks, "\n")
	}
	if digest(a) != digest(b) {
		t.Fatal("two identical runs produced different findings: the SOCKS5 observer is not deterministic")
	}
	s.faulty = true
	c, _, _, _ := pdSOCKS5Run(t, e, s, cases)
	s.faulty = false
	split := func(m map[string]int) int {
		n := 0
		for k, v := range m {
			if strings.HasPrefix(k, "socks5-decision-split|") || strings.HasPrefix(k, "socks5-oracle-mismatch|") {
				n += v
			}
		}
		return n
	}
	if split(c) <= split(a) {
		t.Fatalf("an injected SOCKS5 fault raised asserted findings from %d to only %d: the comparator is not live", split(a), split(c))
	}
	t.Logf("clean: %d asserted findings; with a fault injected into SOCKS5: %d", split(a), split(c))
}
