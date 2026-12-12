package surface

import (
	"errors"
	"fmt"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/KidCarmi/Culvert/internal/contracts"
)

// TestRef names one behavioural test: a Go test function in a _test.go file,
// or a frontend test title in a .spec.ts/.test.ts(x) file.
type TestRef = contracts.TestRef

// Record is an explicit, reasoned statement that a capability was weakened
// (amended) or removed (retired) on purpose. Same semantics as the product
// contracts registry: only a record the head ADDS relative to the base
// excuses a weakening.
type Record = contracts.Record

// Capability is one classified management capability.
type Capability struct {
	ID        string             `yaml:"id"`
	Class     string             `yaml:"class"`
	Owner     string             `yaml:"owner"`
	Claims    []string           `yaml:"claims"`
	Surfaces  map[string]string  `yaml:"surfaces"`
	Tests     map[string]TestRef `yaml:"tests"`
	Rationale string             `yaml:"rationale"`
	Doc       string             `yaml:"doc"`
	// ApprovalExpires is the last date an owner signature may be USED to
	// enter a low-requirement class. It is part of the signed digest, so an
	// archived signature cannot be replayed after it (ASTRA round 1).
	ApprovalExpires string `yaml:"approval_expires"`
	// OwnerAccessor names the package-level variables of the product's root
	// package through which the behavioural harness's effective-state
	// accessors must read this capability's data-path owner (design §16.6,
	// harness_accessor.go). It is required on every managed capability with
	// a binding row. Once in the base, changing or removing it is a
	// weakening. The JSON name is omitted when empty, so the record digests of
	// capabilities without it are unchanged.
	OwnerAccessor []string `yaml:"owner_accessor" json:",omitempty"`
}

// Debt records a requirement a capability does not meet yet. Debt may only
// shrink relative to the base manifest.
type Debt struct {
	Capability string   `yaml:"capability"`
	RootCause  string   `yaml:"root_cause"`
	Missing    []string `yaml:"missing"`
}

// Exemption is a bounded, owned, signed exception for specific declarations.
type Exemption struct {
	ID      string   `yaml:"id"`
	Claims  []string `yaml:"claims"`
	Reason  string   `yaml:"reason"`
	Owner   string   `yaml:"owner"`
	Expires string   `yaml:"expires"`
}

// Tool is a package main that is not a product binary.
type Tool struct {
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
}

// Manifest is contracts/management-surface.yaml.
type Manifest struct {
	Version int      `yaml:"version"`
	Owners  []string `yaml:"owners"`
	// Products are the shipped binaries whose import closure is the
	// discovery scope (design §6.1). Read from the BASE manifest when there
	// is one, so a pull request cannot shrink the scope it is checked in.
	Products     []Product    `yaml:"products"`
	Tools        []Tool       `yaml:"tools"`
	Capabilities []Capability `yaml:"capabilities"`
	Debt         []Debt       `yaml:"debt"`
	Exemptions   []Exemption  `yaml:"exemptions"`
	Amended      []Record     `yaml:"amended"`
	Retired      []Record     `yaml:"retired"`
}

// ManifestPath is the manifest's location relative to the repository root.
const ManifestPath = "contracts/management-surface.yaml"

// ParseManifest decodes a manifest. Unknown fields are an error, so a
// misspelled `surfaces:` cannot silently drop requirements (control NC15d).
func ParseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := yaml.UnmarshalWithOptions(data, &m, yaml.DisallowUnknownField()); err != nil {
		return nil, fmt.Errorf("surface: parse manifest: %w", err)
	}
	if len(m.Products) == 0 {
		return nil, errors.New("surface: parse manifest: no products: discovery would have no scope")
	}
	for i, p := range m.Products {
		if p.Component == "" || p.ModuleDir == "" || p.Main == "" {
			return nil, fmt.Errorf("surface: parse manifest: product #%d needs component, module_dir and main", i+1)
		}
	}
	return &m, nil
}

// capabilityByID indexes a manifest's capabilities.
func (m *Manifest) capabilityByID() map[string]*Capability {
	out := make(map[string]*Capability, len(m.Capabilities))
	for i := range m.Capabilities {
		out[m.Capabilities[i].ID] = &m.Capabilities[i]
	}
	return out
}

// debtByCapability indexes the missing requirements of each capability.
func (m *Manifest) debtByCapability() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, d := range m.Debt {
		if out[d.Capability] == nil {
			out[d.Capability] = map[string]bool{}
		}
		for _, x := range d.Missing {
			out[d.Capability][x] = true
		}
	}
	return out
}

// records is the evaluation of the amended/retired records a head ADDS
// relative to the base (ASTRA round 5): a record excuses a weakening only when
// the owner signed its digest, so an unsigned record is informational and
// excuses nothing.
type records struct {
	excused  map[string]bool     // capability id -> a new record is approved
	unsigned map[string][]string // capability id -> digests of its unapproved new records
}

func newRecords(base, head *Manifest, approved map[string]bool, bindings *BindingsInput) records {
	inBase := map[Record]bool{}
	for _, r := range append(append([]Record{}, base.Amended...), base.Retired...) {
		inBase[r] = true
	}
	rs := records{excused: map[string]bool{}, unsigned: map[string][]string{}}
	bc, hc := base.capabilityByID(), head.capabilityByID()
	var baseRows, headRows map[string]BindingRow
	if bindings != nil {
		baseRows, headRows = parseRows(bindings.Base), parseRows(bindings.Head)
	}
	for _, r := range append(append([]Record{}, head.Amended...), head.Retired...) {
		if inBase[r] || strings.TrimSpace(r.Reason) == "" {
			continue
		}
		d := RecordDigest(r, RecordTransition{BaseCapability: bc[r.ID], HeadCapability: hc[r.ID],
			BaseBinding: rowPtr(baseRows, r.ID), HeadBinding: rowPtr(headRows, r.ID)})
		if approved[d] {
			rs.excused[r.ID] = true
		} else {
			rs.unsigned[r.ID] = append(rs.unsigned[r.ID], d)
		}
	}
	return rs
}

// note explains, for a weakening of id that is not excused, which unsigned
// records would excuse it once approved.
func (rs records) note(id string) string {
	if len(rs.unsigned[id]) == 0 {
		return "no new amended/retired record"
	}
	return "its new amended/retired record is not approved: an owner signature is needed over digest " + strings.Join(rs.unsigned[id], ", ")
}

func rowPtr(rows map[string]BindingRow, id string) *BindingRow {
	if r, ok := rows[id]; ok {
		return &r
	}
	return nil
}
