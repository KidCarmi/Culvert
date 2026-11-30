package main

// categorygroup_trailing_dot_test.go — regression for the category-GROUP
// fail-open on a trailing-dot category pattern (found by #2016's
// investigation; fixed in internal/urlcat patternKey).
//
// An operator who creates a category with the host "evil-td.example." (RFC
// 1034 §3.1: the same name as "evil-td.example") and blocks it by a category
// GROUP rule expects the group rule to block exactly what a single-category
// rule over the same category blocks. Before the fix the membership index
// trimmed the trailing dot and the classification index did not, so the host
// was a MEMBER of the category but CLASSIFIED by no tier;
// categoryGroupMatchesHostScratch answers "no group" for an unclassified host,
// and the group Deny rule handed the request to the next rule.
//
// The oracle is deliberately NOT the group matcher's own earlier body (that
// body read the same classification and shared the defect; see
// categorygroup_uncategorized_test.go). It is the owner's stated semantics: a
// group rule matches when the host belongs to ANY category in the group — the
// verdict of the equivalent single-category rule — plus the fixed expectation
// that the operator's pattern names the destination.

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	tdCatName = "Trailing Dot Cat"
	tdGrpName = "td-grp"
)

// tdInstall creates the category (host with a trailing dot) and the group
// through the operator's doors, as typed, and returns the group's id. POST
// /api/urlcat stores hosts verbatim.
func tdInstall(t *testing.T, armed bool) string {
	t.Helper()
	snapshotCatStore(t)
	snapshotGlobalCategoryGroups(t)
	snapshotConfigVersionsDir(t)
	w := httptest.NewRecorder()
	apiURLCat(w, jsonReq("POST", "/api/urlcat", map[string]any{"name": tdCatName, "hosts": []string{"evil-td.example."}}))
	if w.Code != 200 {
		t.Fatalf("POST /api/urlcat = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	apiCategoryGroups(w, jsonReq("POST", "/api/category-groups", map[string]any{"name": tdGrpName, "categories": []string{tdCatName}}))
	if w.Code != 200 {
		t.Fatalf("POST /api/category-groups = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		Group struct {
			ID string `json:"id"`
		} `json:"group"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.Group.ID == "" {
		t.Fatalf("category-group response %s: id missing (%v)", w.Body.String(), err)
	}
	if armed {
		swapSaaSView(t, embeddedBaselineView())
	} else {
		swapSaaSView(t, nil)
	}
	return created.Group.ID
}

// tdStore is a private store holding one Deny rule and an allow-all below it.
func tdStore(deny PolicyRule) *PolicyStore {
	deny.Priority, deny.Name, deny.Action = 10, "deny", ActionBlockPage
	ps := &PolicyStore{}
	ps.ReplaceAll([]PolicyRule{deny, {Priority: 20, Name: "allow-all", DestFQDN: "*", Action: ActionAllow}})
	return ps
}

func tdDecide(ps *PolicyStore, host string) string {
	if m := ps.Evaluate("203.0.113.7", "", "unauth", host, nil); m != nil && m.Rule != nil {
		return m.Rule.Name
	}
	return "-"
}

func TestCategoryGroup_TrailingDotPattern_GroupDenyEqualsCategoryDeny(t *testing.T) {
	for _, armed := range []bool{false, true} {
		t.Run(map[bool]string{false: "store", true: "armed-view"}[armed], func(t *testing.T) {
			id := tdInstall(t, armed)
			byCategory := tdStore(PolicyRule{DestCategory: URLCategory(tdCatName)})
			groups := map[string]*PolicyStore{
				"group-by-id":   tdStore(PolicyRule{DestCategoryGroup: tdGrpName, DestCategoryGroupID: id}),
				"group-by-name": tdStore(PolicyRule{DestCategoryGroup: tdGrpName}),
			}
			for _, c := range []struct{ host, want string }{
				{"evil-td.example", "deny"},
				{"sub.evil-td.example", "deny"},
				{"EVIL-TD.example.", "deny"},
				{"not-evil-td.example", "allow-all"}, // control: suffix boundary
				{"other.example", "allow-all"},       // control: unrelated host
			} {
				cat := tdDecide(byCategory, c.host)
				if cat != c.want {
					t.Errorf("%s: destCategory rule decided %q, want %q", c.host, cat, c.want)
				}
				for label, ps := range groups {
					if got := tdDecide(ps, c.host); got != cat {
						t.Errorf("%s: %s rule decided %q, the equivalent destCategory rule %q (fail-open when the category rule denies)", c.host, label, got, cat)
					}
				}
			}
		})
	}
}

// The same defect observed as a network outcome: real proxied requests (plain
// HTTP and CONNECT, over a socket to a listener serving handleRequest) to a
// REACHABLE origin the operator blocked by a category GROUP whose category
// lists the host with a trailing dot ("localhost."). Under default allow, a
// missed Deny is forwarded: the origin answers 200 (HTTP) or the tunnel is
// established (CONNECT 200). Enforcement is the block (403) and the origin is
// never contacted. A reachable origin is what makes both verbs discriminating:
// an unresolvable one is refused by CONNECT whether or not policy matched.
func TestCategoryGroup_TrailingDotPattern_BlockedOnTheWire(t *testing.T) {
	var originHits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(origin.Close)
	_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())
	target := net.JoinHostPort("localhost", port)

	allowLoopbackTunnel(t)
	proxyURL := startTestProxy(t) // default allow, real listener
	snapshotCatStore(t)
	snapshotGlobalCategoryGroups(t)
	snapshotConfigVersionsDir(t)
	swapSaaSView(t, nil)

	w := httptest.NewRecorder()
	apiURLCat(w, jsonReq("POST", "/api/urlcat", map[string]any{"name": "Wire TD", "hosts": []string{"localhost."}}))
	if w.Code != 200 {
		t.Fatalf("POST /api/urlcat = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	apiCategoryGroups(w, jsonReq("POST", "/api/category-groups", map[string]any{"name": "wire-grp", "categories": []string{"Wire TD"}}))
	if w.Code != 200 {
		t.Fatalf("POST /api/category-groups = %d %s", w.Code, w.Body.String())
	}

	reqs := []string{
		"GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n",
		"CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n",
	}
	// CONTROL first: with no rule the same requests reach the origin, so the
	// fixture can observe a forwarded request.
	policyStore.ReplaceAll(nil)
	for _, req := range reqs {
		if status := rawProxyStatus(t, proxyURL.Host, req); status != 200 {
			t.Fatalf("control %q: proxy answered %d, want 200 (forwarded)", strings.SplitN(req, "\r\n", 2)[0], status)
		}
	}
	if originHits.Load() == 0 {
		t.Fatal("control: the plain-HTTP request never reached the origin")
	}

	policyStore.ReplaceAll([]PolicyRule{{Priority: 10, Name: "deny-wire-grp", DestCategoryGroup: "wire-grp", Action: ActionBlockPage}})
	before := originHits.Load()
	for _, req := range reqs {
		if status := rawProxyStatus(t, proxyURL.Host, req); status != 403 {
			t.Errorf("%q: proxy answered %d, want 403 (the group Deny rule); 200 means it was forwarded",
				strings.SplitN(req, "\r\n", 2)[0], status)
		}
	}
	if n := originHits.Load() - before; n != 0 {
		t.Errorf("the origin was contacted %d time(s) through a group Deny rule", n)
	}
}

// rawProxyStatus writes one request to the proxy and returns the status code
// of its answer.
func rawProxyStatus(t *testing.T, addr, req string) int {
	t.Helper()
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close() //nolint:errcheck // test cleanup
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup
	return resp.StatusCode
}
