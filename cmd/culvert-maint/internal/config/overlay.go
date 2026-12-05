package config

// overlay.go — the recovery-policy overlay (owner decision D3, milestone 2;
// docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §2).
//
// The admin console may set four recovery policy keys remotely. What it sets
// lives in <state_dir>/policy/overlay.json, a fixed name this package builds,
// and is read once at start. The root-owned config.toml stays the ceiling:
//
//   - a key config.toml sets explicitly is pinned by the host: the overlay
//     never overrides it (owner question Q3, decided);
//   - policy_lock = true pins all four (absent keys keep this build's
//     defaults) and refuses every remote write.
//
// Only the four keys, and only their QUALIFIED values, are representable:
// runtime_recovery offers off and restore_last_gated only, and
// runtime_health_interval a preset menu (owner question Q4, decided). Nothing
// here decides an effective value: the overlay's values are copied into the
// config.toml's raw configuration and the one existing validate resolves
// them, with its cross-key rules (resume = true needs converge; recovery
// needs the observer). Host-trust keys, interrupted_settle, policy_lock itself
// and every internal safety constant are not keys of the overlay and cannot
// be decoded from it.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode"
)

// The four recovery policy keys on the write surface.
const (
	KeyReconcileOnStartup    = "reconcile_on_startup"
	KeyResumeInterruptedGate = "resume_interrupted_gate"
	KeyRuntimeHealthInterval = "runtime_health_interval"
	KeyRuntimeRecovery       = "runtime_recovery"
)

// PolicyKeys lists the write surface's keys in a fixed order.
var PolicyKeys = []string{KeyReconcileOnStartup, KeyResumeInterruptedGate, KeyRuntimeHealthInterval, KeyRuntimeRecovery}

// qualifiedPolicyValues is the agent's own qualified list (§1): a value joins
// it only after its own qualification and owner approval. It is narrower than
// what validate accepts (config.toml may set any duration in range; the
// overlay only the presets).
var qualifiedPolicyValues = map[string]map[string]bool{
	KeyReconcileOnStartup:    {string(ReconcileOff): true, string(ReconcileConverge): true},
	KeyResumeInterruptedGate: {"true": true, "false": true},
	KeyRuntimeHealthInterval: {"off": true, "1m": true, "5m": true, "15m": true, "1h": true, "6h": true, "24h": true},
	KeyRuntimeRecovery:       {string(RecoveryOff): true, string(RecoveryRestoreLastGated): true},
}

// IsPolicyKey reports whether key is one of the four write-surface keys.
func IsPolicyKey(key string) bool {
	_, ok := qualifiedPolicyValues[key]
	return ok
}

// QualifiedPolicyValue reports whether value is a qualified value of key.
func QualifiedPolicyValue(key, value string) bool {
	return qualifiedPolicyValues[key][value]
}

// PolicyValues maps write-surface keys to qualified values.
type PolicyValues map[string]string

// Clone returns a copy (never nil).
func (v PolicyValues) Clone() PolicyValues {
	out := make(PolicyValues, len(v))
	for k, val := range v {
		out[k] = val
	}
	return out
}

// OverlaySchema is the overlay format this build reads and writes.
const OverlaySchema = 1

// OverlayMaxBytes bounds the overlay file (and the agent's request body).
const OverlayMaxBytes = 4096

// overlayRequestIDMax bounds Overlay.RequestID.
const overlayRequestIDMax = 64

// Overlay is the on-disk overlay. The agent serialises it from validated
// typed values (EncodeOverlay); request bytes are never written.
type Overlay struct {
	Schema    int          `json:"schema"`
	Revision  uint64       `json:"revision"`
	Keys      PolicyValues `json:"keys"`
	WrittenAt time.Time    `json:"written_at"`
	RequestID string       `json:"request_id"`
}

// The fixed reason codes of an invalid overlay. Never file content.
const (
	OverlayReasonUnreadable           = "unreadable"
	OverlayReasonNotRegular           = "not_regular_file"
	OverlayReasonTooLarge             = "too_large"
	OverlayReasonMalformed            = "malformed"
	OverlayReasonSchemaNewer          = "schema_newer"
	OverlayReasonSchemaInvalid        = "schema_invalid"
	OverlayReasonRevisionInvalid      = "revision_invalid"
	OverlayReasonUnknownKey           = "unknown_key"
	OverlayReasonValueNotQualified    = "value_not_qualified"
	OverlayReasonRejectedByValidation = "rejected_by_validation"
)

// The overlay states GET /v1/status reports. Pending is decided at request
// time by the server (a revision written since start); the others by start.
const (
	OverlayStateNone    = "none"
	OverlayStatePending = "pending"
	OverlayStateApplied = "applied"
	OverlayStateInvalid = "invalid"
	OverlayStateLocked  = "locked"
)

// OverlayPath is the overlay's fixed path under stateDir.
func OverlayPath(stateDir string) string {
	return filepath.Join(stateDir, "policy", "overlay.json")
}

// DecodeOverlay decodes b strictly. It returns nil and a fixed reason code
// when b is not an overlay this build may apply: an unknown field, an unknown
// key, a value outside the qualified set, a schema other than this build's,
// a zero revision, trailing data, or more than OverlayMaxBytes.
func DecodeOverlay(b []byte) (ov *Overlay, reason string) {
	if len(b) > OverlayMaxBytes {
		return nil, OverlayReasonTooLarge
	}
	var probe struct {
		Schema *int `json:"schema"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, OverlayReasonMalformed
	}
	switch {
	case probe.Schema == nil || *probe.Schema < OverlaySchema:
		return nil, OverlayReasonSchemaInvalid
	case *probe.Schema > OverlaySchema:
		return nil, OverlayReasonSchemaNewer
	}
	var raw struct {
		Schema    int                        `json:"schema"`
		Revision  uint64                     `json:"revision"`
		Keys      map[string]json.RawMessage `json:"keys"`
		WrittenAt time.Time                  `json:"written_at"`
		RequestID string                     `json:"request_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, OverlayReasonMalformed
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, OverlayReasonMalformed
	}
	if raw.Revision == 0 {
		return nil, OverlayReasonRevisionInvalid
	}
	if !validRequestID(raw.RequestID) {
		return nil, OverlayReasonMalformed
	}
	keys, reason := decodeOverlayKeys(raw.Keys)
	if reason != "" {
		return nil, reason
	}
	return &Overlay{Schema: raw.Schema, Revision: raw.Revision, Keys: keys, WrittenAt: raw.WrittenAt.UTC(), RequestID: raw.RequestID}, ""
}

// decodeOverlayKeys maps the keys object onto PolicyValues: every name one
// of the four keys, every value a JSON string in its qualified set.
func decodeOverlayKeys(in map[string]json.RawMessage) (keys PolicyValues, reason string) {
	out := PolicyValues{}
	for k, rv := range in {
		if !IsPolicyKey(k) {
			return nil, OverlayReasonUnknownKey
		}
		var v string
		if err := json.Unmarshal(rv, &v); err != nil {
			return nil, OverlayReasonMalformed
		}
		if !QualifiedPolicyValue(k, v) {
			return nil, OverlayReasonValueNotQualified
		}
		out[k] = v
	}
	return out, ""
}

// validRequestID bounds the request id the agent stores: non-empty, short,
// printable, no space.
func validRequestID(s string) bool {
	if s == "" || len(s) > overlayRequestIDMax {
		return false
	}
	for _, r := range s {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) || r == ' ' {
			return false
		}
	}
	return true
}

// EncodeOverlay serialises o. It refuses anything DecodeOverlay would not
// accept back, so the agent never writes an overlay it would ignore.
func EncodeOverlay(o *Overlay) ([]byte, error) {
	if o == nil || o.Schema != OverlaySchema || o.Revision == 0 || !validRequestID(o.RequestID) {
		return nil, errors.New("config: overlay header is not writable")
	}
	for k, v := range o.Keys {
		if !QualifiedPolicyValue(k, v) {
			return nil, fmt.Errorf("config: overlay value for %q is not qualified", k)
		}
	}
	keys := o.Keys
	if keys == nil {
		keys = PolicyValues{}
	}
	b, err := json.Marshal(Overlay{Schema: o.Schema, Revision: o.Revision, Keys: keys, WrittenAt: o.WrittenAt.UTC(), RequestID: o.RequestID})
	if err != nil {
		return nil, fmt.Errorf("config: encode overlay: %w", err)
	}
	if len(b) > OverlayMaxBytes {
		return nil, errors.New("config: overlay too large")
	}
	return b, nil
}

// OverlayStart is what this process's start did with the overlay.
type OverlayStart struct {
	// State is none, applied, invalid or locked.
	State string
	// Reason is the fixed code of an invalid overlay.
	Reason string
	// Revision, WrittenAt and RequestID describe the overlay read (zero when
	// none, or when it could not be decoded).
	Revision  uint64
	WrittenAt time.Time
	RequestID string
	// Digest is "sha256:<hex>" of the overlay bytes read ("" when none).
	Digest string
	// Keys are the decoded values (nil when none or invalid).
	Keys PolicyValues
	// Applied names the keys whose effective value the overlay supplied:
	// set in it and not pinned by config.toml.
	Applied map[string]bool
}

// PolicyPinned reports whether the host pins key: policy_lock is set, or
// config.toml sets the key (an empty value counts as absent, as validate
// treats it).
func (c *Config) PolicyPinned(key string) bool {
	if c.PolicyLock {
		return true
	}
	pc := c.PolicyConfigured
	switch key {
	case KeyReconcileOnStartup:
		return pc.ReconcileOnStartup != ""
	case KeyResumeInterruptedGate:
		return pc.ResumeInterruptedGate != ""
	case KeyRuntimeHealthInterval:
		return pc.RuntimeHealthInterval != ""
	case KeyRuntimeRecovery:
		return pc.RuntimeRecovery != ""
	}
	return true // not a policy key: never remotely settable
}

// errNoPolicyBase: the Config was not built by Load, so there is no
// config.toml to merge an overlay with.
var errNoPolicyBase = errors.New("config: no config.toml to merge the recovery policy with")

// ResolvePolicy returns the configuration the next start would run with if
// the overlay held v: config.toml's raw values, each unpinned key of v copied
// in, then the one validate. The error is validate's (it names keys and enum
// values only). Provenance (PolicyConfigured, Digest, PolicyLock) stays
// config.toml's. c is not changed.
func (c *Config) ResolvePolicy(v PolicyValues) (*Config, error) {
	next, _, err := c.resolvePolicy(v)
	return next, err
}

func (c *Config) resolvePolicy(v PolicyValues) (*Config, map[string]bool, error) {
	if c.policyBase == nil {
		return nil, nil, errNoPolicyBase
	}
	raw := *c.policyBase
	applied := map[string]bool{}
	for k, val := range v {
		if c.PolicyPinned(k) || !QualifiedPolicyValue(k, val) {
			continue
		}
		applyPolicyValue(&raw, k, val)
		applied[k] = true
	}
	next, err := validate(&raw)
	if err != nil {
		return nil, nil, err
	}
	next.PolicyConfigured, next.Digest, next.policyBase = c.PolicyConfigured, c.Digest, c.policyBase
	return next, applied, nil
}

// applyPolicyValue spells one qualified overlay value the way config.toml
// would, so validate reads it exactly as it reads the file.
func applyPolicyValue(raw *rawConfig, key, val string) {
	switch key {
	case KeyReconcileOnStartup:
		raw.ReconcileOnStartup = val
	case KeyResumeInterruptedGate:
		b := val == "true"
		raw.ResumeInterrupted = &b
	case KeyRuntimeHealthInterval:
		if val == "off" {
			val = "0"
		}
		raw.RuntimeHealth = val
	case KeyRuntimeRecovery:
		raw.RuntimeRecovery = val
	}
}

// ApplyPolicyOverlay reads <state_dir>/policy/overlay.json once and returns
// the configuration this start runs with, with PolicyOverlay saying what was
// done. It never fails (owner question Q2, decided): an overlay that cannot
// be read, decoded or validated is ignored as a whole and c's values (from
// config.toml and defaults) are kept, with the overlay reported invalid. c is
// not changed.
func (c *Config) ApplyPolicyOverlay() *Config {
	keep := func(st OverlayStart) *Config {
		cp := *c
		cp.PolicyOverlay = st
		return &cp
	}
	b, reason, exists := readOverlayFile(OverlayPath(c.StateDir))
	if !exists {
		return keep(OverlayStart{State: OverlayStateNone})
	}
	sum := sha256.Sum256(b)
	st := OverlayStart{Digest: "sha256:" + hex.EncodeToString(sum[:])}
	if reason != "" {
		st.State, st.Reason = OverlayStateInvalid, reason
		return keep(st)
	}
	ov, reason := DecodeOverlay(b)
	if ov == nil {
		st.State, st.Reason = OverlayStateInvalid, reason
		return keep(st)
	}
	st.Revision, st.WrittenAt, st.RequestID, st.Keys = ov.Revision, ov.WrittenAt, ov.RequestID, ov.Keys
	if c.PolicyLock {
		st.State = OverlayStateLocked
		return keep(st)
	}
	next, applied, err := c.resolvePolicy(ov.Keys)
	if err != nil {
		st.State, st.Reason, st.Keys = OverlayStateInvalid, OverlayReasonRejectedByValidation, nil
		return keep(st)
	}
	st.State, st.Applied = OverlayStateApplied, applied
	next.PolicyOverlay = st
	return next
}

// readOverlayFile reads the overlay without following a symlink and bounded
// to OverlayMaxBytes. exists is false only when there is no file at path.
func readOverlayFile(path string) (b []byte, reason string, exists bool) {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, "", false
	case err != nil:
		return nil, OverlayReasonUnreadable, true
	case !fi.Mode().IsRegular():
		return nil, OverlayReasonNotRegular, true
	case fi.Size() > OverlayMaxBytes:
		return nil, OverlayReasonTooLarge, true
	}
	f, err := os.Open(path) // #nosec G304 -- the agent's fixed overlay path under its own state_dir
	if err != nil {
		return nil, OverlayReasonUnreadable, true
	}
	defer func() { _ = f.Close() }()
	b, err = io.ReadAll(io.LimitReader(f, OverlayMaxBytes+1))
	if err != nil {
		return nil, OverlayReasonUnreadable, true
	}
	if len(b) > OverlayMaxBytes {
		return nil, OverlayReasonTooLarge, true
	}
	return b, "", true
}
