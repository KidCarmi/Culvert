package main

// The MCP publication four-eyes check (approval.Store.Approve: approver ==
// requester ⇒ approval_self_approval) is an equality test on the principal the
// admin handlers hand it. They handed it auditActor's "name@client-ip" audit
// rendering, so the SAME administrator was two different principals as soon as
// the second request arrived from another client address (a second machine, a
// VPN hop, IPv4 versus IPv6): the self-approval refusal never fired.
//
// audit_actor_principal_test.go pins the opposite direction (two DISTINCT
// administrators from ONE address stay distinct). This file pins that ONE
// administrator from TWO addresses stays one.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMCPPublication_SameAdminFromAnotherAddressIsSelfApproval(t *testing.T) {
	const (
		requesterIP = "198.51.100.140"
		otherIP     = "198.51.100.141"
		requester   = "foureyes-alice"
		secondAdmin = "foureyes-bob"
	)
	// Same isolation as TestMCPPublication_DistinctLongAdminApprovalIsNotSelfApproval:
	// the expected durability refusal leaves the publication pending in the
	// process-wide singleton.
	resetMCPAdminSingleton()
	t.Cleanup(resetMCPAdminSingleton)
	tenant := "tenant-foureyes-ip-" + time.Now().Format("150405.000000000")
	base := activeMCPPolicyRevision(t, "gateway", requester, requesterIP)
	candidate := `{"schema_version":1,"capability":"gateway","policy_revision":` + strconv.FormatUint(base+1, 10) +
		`,"default_action":"DENY","rules":[]}`
	create := mcpReqAs(t, http.MethodPost, "/api/mcp/publications", requester, requesterIP,
		`{"capability":"gateway","tenant":"`+tenant+`","candidate":`+candidate+`,"expected_base":`+strconv.FormatUint(base, 10)+`}`)
	if create.Code != http.StatusOK {
		t.Fatalf("create publication: %d %s", create.Code, create.Body.String())
	}
	var created struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &created); err != nil || created.RequestID == "" {
		t.Fatalf("create publication returned no request_id: %v %s", err, create.Body.String())
	}
	decide := func(user, clientIP string) *httptest.ResponseRecorder {
		return mcpReqAs(t, http.MethodPost, "/api/mcp/publication-decision", user, clientIP,
			`{"request_id":"`+created.RequestID+`","tenant":"`+tenant+`","action":"approve"}`)
	}

	// NEGATIVE CONTROL: a genuinely different administrator, from the other
	// address, must still pass four-eyes (the decision then fails closed on the
	// unrelated durability gate of the disabled-default posture).
	if got := decide(secondAdmin, otherIP); strings.Contains(got.Body.String(), "approval_self_approval") {
		t.Fatalf("a DISTINCT administrator was refused as self-approval: %d %s", got.Code, got.Body.String())
	}
	// The requester approving their own publication from ANOTHER address is the
	// same person and must be refused as self-approval, exactly as from the
	// original address.
	if got := decide(requester, otherIP); !strings.Contains(got.Body.String(), "approval_self_approval") {
		t.Fatalf("the requester approved their own publication from a second client address and "+
			"four-eyes did not refuse it as self-approval (%d %s): the compared principal carries the client IP",
			got.Code, got.Body.String())
	}
	if got := decide(requester, requesterIP); !strings.Contains(got.Body.String(), "approval_self_approval") {
		t.Fatalf("the requester approving from the original address was not refused: %d %s", got.Code, got.Body.String())
	}
}
