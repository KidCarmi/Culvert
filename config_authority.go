package main

// ── Configuration authority (CFG-001, managed data planes) ───────────────
//
// configSurfaceRow.Owner names the runtime STORE that holds a setting.
// Authority answers a different question: on a managed data plane, who may
// change the setting's value? The two do not coincide. A store can live on
// every node (policyStore, ipf, bl) while only the control plane decides
// what it holds on a data plane, and a cluster-synced row is not CP-owned
// merely because it rides in ConfigSnapshot: its DP apply semantics decide.
//
// The registry row is the single classification. Every local mutation path
// on a managed data plane consults it through localAuthority:
//
//   - config import refuses, before anything is decoded into a store, a file
//     that would change a control-plane-governed setting
//     (importAuthorityConflicts);
//   - config rollback restores node-owned settings and leaves governed ones
//     exactly as the control plane last published them (applyConfigBackup
//     gates; preserveControlPlaneOwned for the pre-apply checks and the
//     preview);
//   - a dedicated admin door refuses with 409 (refuseManagedDataPlaneWrite).
//
// The control plane's own snapshot apply is NOT a local operation and never
// consults this view. Standalone nodes, control planes and HA pairs are not
// managed data planes, so every row is node-owned there and nothing changes
// for them.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/KidCarmi/Culvert/internal/pac"
)

// configAuthority classifies who may change a setting on a managed data plane.
type configAuthority uint8

const (
	// rowAuthorityUnset is the zero value. On a row that is not cluster-synced it
	// means node-owned (no control plane ever sends it). A cluster-synced
	// kindConfig row must declare its authority explicitly
	// (TestConfigAuthority_SyncedRowsDeclareAuthority); an unset synced row is
	// treated as control-plane-governed, the fail-closed reading.
	rowAuthorityUnset configAuthority = iota
	// rowAuthorityNode: the node decides on every role.
	rowAuthorityNode
	// rowAuthorityControlPlane: on a managed data plane only the control plane's
	// snapshot may change the value.
	rowAuthorityControlPlane
	// rowAuthoritySplit: the value has a control-plane half and a node-owned
	// half that whole-value surfaces cannot tell apart (the blocklist: the
	// CP-supplied entries and the data plane's own manual blocks share one
	// list, and neither an export nor a config version records which entry
	// is which). Whole-value surfaces (import, rollback) protect it like a
	// control-plane row; dedicated doors that touch only the node half (a
	// manual block) stay open.
	rowAuthoritySplit
)

func (a configAuthority) String() string {
	switch a {
	case rowAuthorityNode:
		return "node"
	case rowAuthorityControlPlane:
		return "control-plane"
	case rowAuthoritySplit:
		return "split"
	default:
		return "unset"
	}
}

// The registry readers below are plain functions that return values, never a
// row pointer: the management-surface gate reads configSurfaces statically and
// must be able to prove that every use of it only reads
// (internal/contracts/surface/readonly.go).

// effectiveAuthority resolves the unset zero value (see rowAuthorityUnset).
func effectiveAuthority(row *configSurfaceRow) configAuthority {
	if row.Authority != rowAuthorityUnset {
		return row.Authority
	}
	if row.ClusterSynced {
		return rowAuthorityControlPlane
	}
	return rowAuthorityNode
}

// controlPlaneGoverned reports whether a managed data plane must not change
// the row's value through a local whole-value surface.
func controlPlaneGoverned(row *configSurfaceRow) bool {
	a := effectiveAuthority(row)
	return a == rowAuthorityControlPlane || a == rowAuthoritySplit
}

// nodeMayOwn reports whether the registry declares id as a row the control
// plane does not govern. An ID the registry does not know is not (fail-closed).
func nodeMayOwn(id string) bool {
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if row.ID == id {
			return !controlPlaneGoverned(row)
		}
	}
	return false
}

// localAuthority is the ownership view ONE local operation runs under. It is
// taken once, at the start, so a role change mid-operation cannot apply half
// of a rollback under one view and half under the other.
type localAuthority struct{ managed bool }

func currentLocalAuthority() localAuthority {
	return localAuthority{managed: isManagedDataPlane()}
}

// mayChange reports whether a local operation may change the row. An ID the
// registry does not know is refused (fail-closed); the registry tests pin
// every ID the gates use.
func (la localAuthority) mayChange(rowID string) bool {
	return !la.managed || nodeMayOwn(rowID)
}

// authorityHeldRow names one governed setting a local operation left alone
// (rollback) or refused to change (import), with the configBackup JSON key an
// operator sees in an exported file.
type authorityHeldRow struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

// backupFieldsOf returns the configBackup fields a row binds.
func backupFieldsOf(row *configSurfaceRow) []string {
	var out []string
	for _, b := range row.Bindings {
		if b.Struct == "configBackup" {
			out = append(out, b.Field)
		}
	}
	return out
}

// backupJSONKey returns the JSON key of a configBackup field.
func backupJSONKey(field string) string {
	f, ok := reflect.TypeOf(configBackup{}).FieldByName(field)
	if !ok {
		return field
	}
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "" || name == "-" {
		return field
	}
	return name
}

// authorityVolatileKeys lists, per row, the element keys that are per-node
// runtime handles rather than configuration, so two nodes holding the same
// configuration compare equal. RewriteRule.ID is reassigned by SetRules on
// every install (rewrite.Rule); the stable management identity (stableId) is
// compared.
var authorityVolatileKeys = map[string][]string{
	"rewrite_rules": {"id"},
}

// authorityCanon renders a configBackup field value for an ownership
// comparison: JSON (so omitempty and nil-versus-empty read the same on both
// sides), string slices order-insensitively (host and pattern lists are sets),
// and per-row volatile keys removed from slice elements. Struct slices keep
// their order: rule order can be significant, and a false "differs" only
// refuses an operation, never lets one through.
func authorityCanon(rowID string, v reflect.Value) string {
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.String {
		s := make([]string, v.Len())
		for i := range s {
			s[i] = v.Index(i).String()
		}
		sort.Strings(s)
		return strings.Join(s, "\n")
	}
	if keys := authorityVolatileKeys[rowID]; len(keys) > 0 && v.Kind() == reflect.Slice {
		parts := make([]string, 0, v.Len())
		for i := 0; i < v.Len(); i++ {
			parts = append(parts, canonWithoutKeys(v.Index(i).Interface(), keys))
		}
		return strings.Join(parts, "\n")
	}
	b, err := json.Marshal(v.Interface())
	if err != nil {
		return fmt.Sprintf("unmarshalable:%v", err) // never equal to a real value's JSON
	}
	return string(b)
}

func canonWithoutKeys(v any, keys []string) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("unmarshalable:%v", err)
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return string(b)
	}
	for _, k := range keys {
		delete(m, k)
	}
	out, err := json.Marshal(m)
	if err != nil {
		return string(b)
	}
	return string(out)
}

// importValueEmpty mirrors config import's skip rule: an absent or empty
// section (zero scalar, nil or empty list/map, nil pointer, or a struct whose
// every field is empty) is not imported at all, so it changes nothing.
func importValueEmpty(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return v.IsNil() || importValueEmpty(v.Elem())
	case reflect.Slice, reflect.Map:
		return v.Len() == 0
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() && !importValueEmpty(v.Field(i)) {
				return false
			}
		}
		return true
	default:
		return v.IsZero()
	}
}

// importAppliesWhen is config import's own rule, per governed section whose
// rule is not "the section is non-empty" (importValueEmpty): when import
// applies it at all. The SaaS feed's five fields install together whenever
// the protocol is set (importSaaSFeedConfig), false and zero included; the
// rate limit and connection cap apply only when positive; a default action
// applies only when it is exactly allow or deny (POL-007: anything else is
// ignored with a warning). A conflict is a section import would apply with a
// different value, so these rules must match apiConfigImport's.
var importAppliesWhen = map[string]func(in *configBackup) bool{
	"saas_feed_managed":         importsSaaSFeed,
	"saas_feed_enabled":         importsSaaSFeed,
	"saas_feed_url":             importsSaaSFeed,
	"saas_feed_protocol":        importsSaaSFeed,
	"saas_feed_refresh_seconds": importsSaaSFeed,
	"rate_limit_rpm":            func(in *configBackup) bool { return in.RateLimitRPM > 0 },
	"conn_limit_max_per_ip":     func(in *configBackup) bool { return in.ConnLimitMaxPerIP > 0 },
	"default_action": func(in *configBackup) bool {
		_, ok := parseDefaultAction(in.DefaultAction)
		return ok
	},
}

func importsSaaSFeed(in *configBackup) bool { return in.SaaSFeedProtocol != "" }

// importApplies reports whether config import would apply the section of rowID
// whose value in the file is v.
func importApplies(rowID string, in *configBackup, v reflect.Value) bool {
	if rule, ok := importAppliesWhen[rowID]; ok {
		return rule(in)
	}
	return !importValueEmpty(v)
}

// governedBackupField is one configBackup field of a control-plane-governed row.
type governedBackupField struct{ rowID, field string }

// governedRollbackFields and governedImportFields list the configBackup fields
// of every control-plane-governed row the surface carries, in registry order.
func governedRollbackFields() []governedBackupField {
	var out []governedBackupField
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if row.Rollback {
			out = append(out, governedBackupFieldsOf(row)...)
		}
	}
	return out
}

func governedImportFields() []governedBackupField {
	var out []governedBackupField
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if row.Import {
			out = append(out, governedBackupFieldsOf(row)...)
		}
	}
	return out
}

func governedBackupFieldsOf(row *configSurfaceRow) []governedBackupField {
	if row.Kind != kindConfig || !controlPlaneGoverned(row) {
		return nil
	}
	var out []governedBackupField
	for _, f := range backupFieldsOf(row) {
		out = append(out, governedBackupField{rowID: row.ID, field: f})
	}
	return out
}

// preserveControlPlaneOwned rewrites target so every control-plane-governed
// rollback field holds the CURRENT value, and returns the rows whose stored
// value differed (what the rollback will leave to the control plane). The
// result is what a managed data plane's rollback actually restores, so the
// pre-apply checks and the preview judge exactly that. No-op off a managed
// data plane.
func (la localAuthority) preserveControlPlaneOwned(target, current *configBackup) []authorityHeldRow {
	if !la.managed {
		return nil
	}
	var held []authorityHeldRow
	tv := reflect.ValueOf(target).Elem()
	cv := reflect.ValueOf(current).Elem()
	for _, g := range governedRollbackFields() {
		t, c := tv.FieldByName(g.field), cv.FieldByName(g.field)
		if authorityCanon(g.rowID, t) != authorityCanon(g.rowID, c) {
			held = append(held, authorityHeldRow{ID: g.rowID, Key: backupJSONKey(g.field)})
		}
		t.Set(c)
	}
	return held
}

// rollbackOwnershipView takes the one ownership view a configuration rollback
// runs under and applies preserveControlPlaneOwned to its target with it, so
// the preview, the pre-apply checks, the held list and the apply agree.
func rollbackOwnershipView(target *configBackup) (localAuthority, []authorityHeldRow) {
	la := currentLocalAuthority()
	return la, la.preserveControlPlaneOwned(target, captureConfigBackup())
}

// refreshCoupledGovernedImport re-reads, under the import's exclusive apply
// lock (which the control-plane snapshot apply also takes), the governed rows
// import keeps for their node-owned half (importKeepsCoupledRows). The
// conflict check let them through only because they equalled the node's
// value; a snapshot that changed that value since then must not be undone.
func (la localAuthority) refreshCoupledGovernedImport(b *configBackup) {
	if b.ConnLimitMaxPerIP > 0 && !la.mayChange("conn_limit_max_per_ip") {
		b.ConnLimitMaxPerIP = connLimiter.MaxPerIP()
	}
}

// importAuthorityConflicts returns the control-plane-governed settings an
// import file would change on this node: a section the import would apply
// (non-empty, per import's skip rule) whose value differs from the node's
// current one. A file exported from a converged node of the same fleet
// carries the control plane's values and conflicts with nothing, so it stays
// importable for its node-owned sections. Empty off a managed data plane.
func (la localAuthority) importAuthorityConflicts(in, current *configBackup) []authorityHeldRow {
	if !la.managed {
		return nil
	}
	var out []authorityHeldRow
	iv := reflect.ValueOf(in).Elem()
	cv := reflect.ValueOf(current).Elem()
	for _, g := range governedImportFields() {
		v := iv.FieldByName(g.field)
		if !importApplies(g.rowID, in, v) {
			continue
		}
		if authorityCanon(g.rowID, v) != authorityCanon(g.rowID, cv.FieldByName(g.field)) {
			out = append(out, authorityHeldRow{ID: g.rowID, Key: backupJSONKey(g.field)})
		}
	}
	return out
}

// currentImportComparable is the node's current value of every import
// section that can be control-plane-governed: the rollback capture plus the
// import-only rows it does not carry.
func currentImportComparable() *configBackup {
	cur := captureConfigBackup()
	cur.ConnLimitEnabled = connLimiter.Enabled()
	cur.ConnLimitMaxPerIP = connLimiter.MaxPerIP()
	return cur
}

// importAuthorityRefusal is the operator-facing 409 text for an import a
// managed data plane refuses.
func importAuthorityRefusal(conflicts []authorityHeldRow) string {
	keys := make([]string, 0, len(conflicts))
	for _, c := range conflicts {
		keys = append(keys, c.Key)
	}
	return "import refused: this data-plane node is managed by its control plane, and the file would change " +
		"settings the control plane owns (" + strings.Join(keys, ", ") + "). Nothing was imported. " +
		"Import the file on the control plane, which publishes it to this node, or remove those sections " +
		"to import only this node's own settings."
}

// saasFeedRowsLocallyOwned reports whether the node owns every SaaS feed
// configuration row; the five install together (installSaaSFeedDurable).
func saasFeedRowsLocallyOwned(la localAuthority) bool {
	for _, id := range []string{"saas_feed_managed", "saas_feed_enabled", "saas_feed_url", "saas_feed_protocol", "saas_feed_refresh_seconds"} {
		if !la.mayChange(id) {
			return false
		}
	}
	return true
}

// importKeepsCoupledRows are governed rows import must NOT drop, because the
// section carries a node-owned half that only applies alongside it, and an
// equal value (the only one importAuthorityConflicts lets through) re-applies
// what the node already runs. The connection cap carries the node-owned
// enable flag (apiConfigImport applies enable/disable only with a cap).
var importKeepsCoupledRows = map[string]bool{
	"conn_limit_max_per_ip": true,
}

// dropControlPlaneOwnedImport clears, in an import file that passed
// importAuthorityConflicts, every control-plane-governed section: each one
// equals the node's current value or is empty, and import skips an empty
// section, so the governed state is left exactly as published — including
// under merge semantics that would otherwise append a second copy of an equal
// list. No-op off a managed data plane.
func (la localAuthority) dropControlPlaneOwnedImport(b *configBackup) {
	if !la.managed {
		return
	}
	bv := reflect.ValueOf(b).Elem()
	for _, g := range governedImportFields() {
		if importKeepsCoupledRows[g.rowID] {
			continue
		}
		f := bv.FieldByName(g.field)
		f.Set(reflect.Zero(f.Type()))
	}
}

// addHeldByControlPlane adds, to a rollback response, the settings the
// version held a different value for that this managed data plane left to the
// control plane. Absent when none.
func addHeldByControlPlane(resp map[string]any, held []authorityHeldRow) {
	if len(held) > 0 {
		resp["held_by_control_plane"] = held
	}
}

// rollbackHeldByControlPlaneReason is the rollback-scope answer for a
// control-plane-governed row on a managed data plane.
const rollbackHeldByControlPlaneReason = "control-plane managed on this data-plane node: a rollback here leaves it as the control plane last published it; roll it back on the control plane"

// rollbackHeldSplitReason is the answer for a split-authority row (the
// blocklist): its control-plane and node-owned entries are recorded as one list.
const rollbackHeldSplitReason = "holds the control plane's entries and this node's manual blocks in one list that versions do not record apart, so a rollback on this data-plane node leaves it unchanged; edit manual blocks on the blocklist page"

// rollbackExcludedConfigSurfacesFor is the rollback-scope answer under one
// ownership view: the registry's static exclusions plus, on a managed data
// plane, every rollback-surface row the control plane governs there.
func rollbackExcludedConfigSurfacesFor(la localAuthority) []rollbackExcludedSetting {
	out := rollbackExcludedConfigSurfaces()
	if !la.managed {
		return out
	}
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if row.Kind != kindConfig || !row.Rollback || la.mayChange(row.ID) {
			continue
		}
		reason := rollbackHeldByControlPlaneReason
		if effectiveAuthority(row) == rowAuthoritySplit {
			reason = rollbackHeldSplitReason
		}
		out = append(out, rollbackExcludedSetting{ID: row.ID, Reason: reason})
	}
	return out
}

// pacExclusionsChanged reports whether two exclusion lists differ as sets
// (the comparison every ownership decision uses for string lists).
func pacExclusionsChanged(cur, next []string) bool {
	return authorityCanon("pac_exclusions", reflect.ValueOf(pacEffectiveExclusions(cur))) !=
		authorityCanon("pac_exclusions", reflect.ValueOf(pacEffectiveExclusions(next)))
}

// pacEffectiveExclusions is the canonical form of an exclusion list as the
// PAC file is compiled from it (lenient: what a peer, import or rollback
// stored raw compares equal to the same list an operator re-sends).
func pacEffectiveExclusions(raw []string) []string {
	n := pac.NormalizeLenient(pac.Config{Exclusions: raw})
	out := make([]string, 0, len(n.Exclusions))
	for _, e := range n.Exclusions {
		out = append(out, e.Canonical())
	}
	return out
}
