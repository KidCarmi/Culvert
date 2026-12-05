package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// MaxApprovalDays bounds an exemption's expiry and a low-requirement class's
// approval_expires (design §5.4).
const MaxApprovalDays = 180

// ApprovalNamespace is the ssh-keygen -Y namespace approvals are signed in.
const ApprovalNamespace = "culvert-mgmt-approval"

const dateLayout = "2006-01-02"

// digestOf binds an approval to exact content. The content is JSON-encoded,
// not joined with separators: a claim containing a separator must not collide
// with two claims (ASTRA round 1).
func digestOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		// Only plain structs of strings are passed in; they always marshal.
		panic(fmt.Sprintf("surface: digest: %v", err))
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

// ExemptionDigest is the content digest an exemption's approval signs.
func ExemptionDigest(e *Exemption) string {
	return digestOf(struct {
		Kind                   string
		ID                     string
		Claims                 []string
		Reason, Owner, Expires string
	}{"exemption", e.ID, e.Claims, e.Reason, e.Owner, e.Expires})
}

// CapabilityDigest is the content digest that entering a low-requirement
// class signs. Claims are sorted, so reordering does not void an approval;
// any widening does.
func CapabilityDigest(c *Capability) string {
	cl := append([]string{}, c.Claims...)
	sort.Strings(cl)
	return digestOf(struct {
		Kind                            string
		ID, Class, Owner                string
		Claims                          []string
		Rationale, Doc, ApprovalExpires string
	}{"capability", c.ID, c.Class, c.Owner, cl, c.Rationale, c.Doc, c.ApprovalExpires})
}

// window checks that date is a valid date after today and within the
// approval horizon. It returns "" when it is.
func window(date, today string) string {
	exp, err := time.Parse(dateLayout, date)
	if err != nil {
		return fmt.Sprintf("%q is not a date (required)", date)
	}
	now, err := time.Parse(dateLayout, today)
	if err != nil {
		return fmt.Sprintf("today %q is not a date", today)
	}
	switch {
	case !exp.After(now):
		return "has passed (" + date + ")"
	case exp.Sub(now) > MaxApprovalDays*24*time.Hour:
		return fmt.Sprintf("is beyond the %d-day horizon", MaxApprovalDays)
	}
	return ""
}

// lowRequirementApprovals: entering a low-requirement class (a new capability,
// a class change, or new claims) needs an owner approval bound to the
// capability's content and a live approval_expires. Once an entry is in the
// base unchanged it needs no re-signing.
func (c *checker) lowRequirementApprovals() {
	if c.in.Base == nil {
		return // first introduction: the base comparison starts with the next change
	}
	base := c.in.Base.capabilityByID()
	for i := range c.in.Head.Capabilities {
		cp := &c.in.Head.Capabilities[i]
		if !classRules[cp.Class].lowRequirement || !enteredOrGrew(base[cp.ID], cp) {
			continue
		}
		if !c.in.Approved[CapabilityDigest(cp)] && c.policyAuthorized(base[cp.ID], cp) {
			continue
		}
		if msg := window(cp.ApprovalExpires, c.in.Today); msg != "" {
			c.bad("%s: entering low-requirement class %s: approval_expires %s: the signature can no longer be used", cp.ID, cp.Class, msg)
		}
		if d := CapabilityDigest(cp); !c.in.Approved[d] {
			c.bad("%s: entering low-requirement class %s needs an owner approval bound to digest %s%s", cp.ID, cp.Class, d, c.unusableCover(base[cp.ID], cp))
		}
	}
}

// policyAuthorized: a valid BASE standing policy replaces the per-entry
// signature, and every use is listed (design §16.2). It also replaces the
// classification's approval_expires ONLY when it provides an effective,
// enforceable expiry at this check's live clock (owner rule B); otherwise the
// classification needs its own live one. It reports whether a policy covered
// cp (whatever it then required).
func (c *checker) policyAuthorized(b, cp *Capability) bool {
	p := c.standingPolicy(b, cp)
	if p == nil {
		return false
	}
	if c.in.PolicyUses != nil {
		*c.in.PolicyUses = append(*c.in.PolicyUses, policyUse(p, cp))
	}
	if p.EnforceableExpiry(c.in.Today) {
		return true
	}
	if msg := window(cp.ApprovalExpires, c.in.Today); msg != "" {
		c.bad("%s: entering low-requirement class %s: approval_expires %s: standing policy %s provides no enforceable expiry at %s (validated at this clock, before its expires, at most %d months), so the classification needs its own",
			cp.ID, cp.Class, msg, p.ID, c.in.Today, maxPolicyMonths)
	}
	return true
}

func enteredOrGrew(b, h *Capability) bool {
	if b == nil || b.Class != h.Class {
		return true
	}
	return len(missingFrom(h.Claims, b.Claims)) > 0
}

// exemptions: bounded, owned, approved.
func (c *checker) exemptions() {
	for i := range c.in.Head.Exemptions {
		e := &c.in.Head.Exemptions[i]
		c.claim(e.ID, e.Claims)
		if strings.TrimSpace(e.Reason) == "" || !contains(c.ref.Owners, e.Owner) {
			c.bad("%s: exemption needs a reason and an accountable owner from the base manifest", e.ID)
		}
		switch msg := window(e.Expires, c.in.Today); {
		case msg == "":
		case strings.HasPrefix(msg, "has passed"):
			c.bad("%s: exemption expired on %s", e.ID, e.Expires)
		case strings.HasPrefix(msg, "is beyond"):
			c.bad("%s: exemption expiry beyond the %d-day horizon", e.ID, MaxApprovalDays)
		default:
			c.bad("%s: exemption expiry %s", e.ID, msg)
		}
		if c.in.Base != nil && !hasExemption(c.in.Base.Exemptions, e) && !c.in.Approved[ExemptionDigest(e)] {
			c.bad("%s: new or changed exemption without an owner approval bound to digest %s", e.ID, ExemptionDigest(e))
		}
	}
}

func hasExemption(list []Exemption, e *Exemption) bool {
	want := ExemptionDigest(e)
	for i := range list {
		if ExemptionDigest(&list[i]) == want {
			return true
		}
	}
	return false
}

// RecordTransition is everything the base comparison and the probe-vector
// comparison read for one capability: its base and head manifest entries
// (nil when absent) and its base and head binding rows (nil when absent).
type RecordTransition struct {
	BaseCapability, HeadCapability *Capability
	BaseBinding, HeadBinding       *BindingRow
}

// RecordDigest is the content digest an amended/retired record's approval
// signs: the record and the exact transition it excuses (ASTRA rounds 5 and
// 6), so a signature excuses exactly the weakening it describes and nothing
// further.
func RecordDigest(r Record, t RecordTransition) string {
	return digestOf(struct {
		Kind       string
		ID, Reason string
		Transition RecordTransition
	}{"record", r.ID, r.Reason, t})
}
