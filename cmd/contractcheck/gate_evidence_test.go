package main

import (
	"strings"
	"testing"
)

// The ADR-0066 requirement-4 evidence protections at the command level,
// run exactly as the trusted workflow runs the enforcing gate (no
// -bindings): the bound engine's effective-state accessors must read the
// declared data-path owner, and a pull request that removes or rewrites
// harness evidence needs an owner-approved MGT-001 record.

// withRegistry sets the product-contract registry the shrink rule reads
// (gateBase already carries it; the explicit call keeps each test's
// dependency on it visible).
func withRegistry(g gateTree) gateTree {
	g = g.clone()
	g["contracts/registry.yaml"] = gateRegistry
	return g
}

const gateWidgetEffective = `Effective:   func(string) string { return strconv.Itoa(widgetOwner.Size()) },`

func TestGateEvidence_AccessorMustReadTheDeclaredOwner(t *testing.T) {
	t.Run("negative/Effective returns a probe constant", func(t *testing.T) {
		head := gateBase().clone().edit(t, gateBindings, gateWidgetEffective,
			`Effective:   func(string) string { return "1" },`)
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "proxy.widget.size: Engine.Effective")
	})
	t.Run("negative/Effective echoes its probe", func(t *testing.T) {
		head := gateBase().clone().edit(t, gateBindings, gateWidgetEffective,
			`Effective:   func(v string) string { return v },`)
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "proxy.widget.size: Engine.Effective")
	})
	t.Run("negative/owner_accessor missing", func(t *testing.T) {
		head := gateBase().clone().edit(t, gateManifest, "    owner_accessor: [widgetOwner]\n", "")
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "proxy.widget.size: managed capability with a binding row has no owner_accessor")
	})
	t.Run("negative/owner_accessor changed needs owner authorization", func(t *testing.T) {
		head := gateBase().clone().edit(t, "main.go", "var widgetOwner = widget.New()\n",
			"var widgetOwner = widget.New()\n\nvar shadowOwner = widget.New()\n")
		head.edit(t, gateManifest, "    owner_accessor: [widgetOwner]\n", "    owner_accessor: [shadowOwner]\n")
		head.edit(t, gateBindings, gateWidgetEffective,
			`Effective:   func(string) string { return strconv.Itoa(shadowOwner.Size()) },`)
		head[gateBindings] = strings.ReplaceAll(head[gateBindings], "widgetOwner.Size()", "shadowOwner.Size()")
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "owner_accessor changed or removed")
	})
	t.Run("positive/accessor parameter renamed", func(t *testing.T) {
		head := gateBase().clone().edit(t, gateBindings, gateWidgetEffective,
			`Effective:   func(probe string) string { return strconv.Itoa(widgetOwner.Size()) },`)
		out, err := gateVerdict(t, gateBase(), head)
		mustPass(t, out, err)
	})
	// Every statement of the engine constructor is fingerprinted (an owner
	// write added to an accessor is not something the accessor rule sees),
	// so even an equivalent restatement of an accessor is a rewrite that
	// needs a record; the accessor rule itself still accepts it.
	t.Run("negative/accessor restated through a local", func(t *testing.T) {
		head := gateBase().clone().edit(t, gateBindings, gateWidgetEffective,
			`Effective:   func(probe string) string { n := widgetOwner.Size(); return strconv.Itoa(n) },`)
		out, err := gateVerdict(t, gateBase(), head)
		mustFail(t, out, err, "MGT-001 harness evidence removed or rewritten: func widgetEngine", "no new amended/retired MGT-001 record")
		if strings.Contains(out, "Engine.Effective") {
			t.Fatalf("the accessor rule refused an owner-derived accessor: %s", out)
		}
	})
}

const gateWidgetCheck = `rec.check(mgmtPhaseApplies, b.Engine.Effective(v) != "", "%s: %s not in force", b.Capability, v)`

func TestGateEvidence_HarnessShrinkNeedsAnApprovedRecord(t *testing.T) {
	base := withRegistry(gateBase())
	weaken := func() gateTree {
		return base.clone().edit(t, gateBindings, gateWidgetCheck,
			`rec.check(mgmtPhaseApplies, true, "%s: %s not in force", b.Capability, v)`)
	}
	t.Run("negative/assertion weakened, no record", func(t *testing.T) {
		out, err := gateVerdict(t, base, weaken())
		mustFail(t, out, err, "MGT-001 harness evidence removed or rewritten", "no new amended/retired MGT-001 record")
	})
	t.Run("negative/requireSound deleted", func(t *testing.T) {
		head := base.clone().edit(t, gateBindings, "\trec.requireSound(t)\n", "\t_ = t\n")
		out, err := gateVerdict(t, base, head)
		mustFail(t, out, err, "requireSound")
	})
	recorded := func() gateTree {
		return weaken().edit(t, "contracts/registry.yaml", "amended: []\n",
			"amended:\n  - id: MGT-001\n    reason: \"the applies check is proven elsewhere\"\n")
	}
	out, err := gateVerdict(t, base, recorded())
	t.Run("negative/unsigned record", func(t *testing.T) {
		mustFail(t, out, err, "its new MGT-001 record is not approved")
	})
	digest := approvalDigest(t, out)
	t.Run("negative/approval of another digest", func(t *testing.T) {
		out, err := gateVerdict(t, base, recorded(), strings.Repeat("0", 32))
		mustFail(t, out, err, "is not approved")
	})
	t.Run("positive/owner-approved record", func(t *testing.T) {
		out, err := gateVerdict(t, base, recorded(), digest)
		mustPass(t, out, err)
	})
	t.Run("positive/added assertion", func(t *testing.T) {
		head := base.clone().edit(t, gateBindings, gateWidgetCheck, gateWidgetCheck+`
			rec.check(mgmtPhaseApplies, b.Engine.Fingerprint() != "", "%s: no fingerprint", b.Capability)`)
		out, err := gateVerdict(t, base, head)
		mustPass(t, out, err)
	})
	t.Run("positive/reworded message", func(t *testing.T) {
		head := base.clone().edit(t, gateBindings, `"%s: %s not in force"`, `"%s: value %s is not enforced"`)
		out, err := gateVerdict(t, base, head)
		mustPass(t, out, err)
	})
}
