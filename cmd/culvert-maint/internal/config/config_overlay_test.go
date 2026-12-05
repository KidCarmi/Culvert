package config

// config_overlay_test.go — the recovery-policy overlay (owner decision D3,
// milestone 2; docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §2): its
// strict decoder, the precedence of config.toml over it (an explicit key pins,
// policy_lock pins all four), and the merge, which must decide nothing itself:
// every value goes through the same validate a config.toml does.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
)

const overlayULID = "01JDQ7Z5ZK8Q3W4E5R6T7Y8V9B"

func validOverlayJSON(keys string) string {
	return `{"schema":1,"revision":3,"keys":{` + keys + `},"written_at":"2026-12-01T10:00:00Z","request_id":"01JDQ7Z5ZK8Q3W4E5R6T7Y8V9A"}`
}

// TestDecodeOverlay_Strict (§8.1): unknown field, unknown key, a value outside
// the qualified set and a newer schema each make the overlay invalid, with a
// fixed reason code.
func TestDecodeOverlay_Strict(t *testing.T) {
	ok, reason := DecodeOverlay([]byte(validOverlayJSON(`"runtime_health_interval":"5m","runtime_recovery":"restore_last_gated","reconcile_on_startup":"off","resume_interrupted_gate":"false"`)))
	if reason != "" || ok == nil {
		t.Fatalf("a valid overlay was refused: %q", reason)
	}
	if ok.Revision != 3 || ok.Keys[KeyRuntimeHealthInterval] != "5m" || ok.Keys[KeyResumeInterruptedGate] != "false" || len(ok.Keys) != 4 {
		t.Errorf("decoded = %+v", ok)
	}
	for _, tc := range []struct {
		name, body, reason string
	}{
		{"unknown top-level field", strings.Replace(validOverlayJSON(``), `"schema":1`, `"schema":1,"path":"/etc/shadow"`, 1), OverlayReasonMalformed},
		{"unknown key", validOverlayJSON(`"interrupted_settle":"0s"`), OverlayReasonUnknownKey},
		{"host trust key", validOverlayJSON(`"allow_peers":"0"`), OverlayReasonUnknownKey},
		{"threshold is not a key", validOverlayJSON(`"recovery_threshold":"1"`), OverlayReasonUnknownKey},
		{"unqualified recovery mode", validOverlayJSON(`"runtime_recovery":"restore_anything"`), OverlayReasonValueNotQualified},
		{"unqualified reconcile mode", validOverlayJSON(`"reconcile_on_startup":"adopt"`), OverlayReasonValueNotQualified},
		{"interval outside the preset menu", validOverlayJSON(`"runtime_health_interval":"2m"`), OverlayReasonValueNotQualified},
		{"interval spelled as a duration", validOverlayJSON(`"runtime_health_interval":"5m0s"`), OverlayReasonValueNotQualified},
		{"resume as yes", validOverlayJSON(`"resume_interrupted_gate":"yes"`), OverlayReasonValueNotQualified},
		{"non-string value", validOverlayJSON(`"resume_interrupted_gate":true`), OverlayReasonMalformed},
		{"newer schema", strings.Replace(validOverlayJSON(``), `"schema":1`, `"schema":2`, 1), OverlayReasonSchemaNewer},
		{"no schema", strings.Replace(validOverlayJSON(``), `"schema":1,`, ``, 1), OverlayReasonSchemaInvalid},
		{"revision zero", strings.Replace(validOverlayJSON(``), `"revision":3`, `"revision":0`, 1), OverlayReasonRevisionInvalid},
		{"trailing data", validOverlayJSON(``) + `{}`, OverlayReasonMalformed},
		{"not json", `revision = 3`, OverlayReasonMalformed},
		{"null keys object is fine but a list is not", strings.Replace(validOverlayJSON(``), `"keys":{}`, `"keys":[]`, 1), OverlayReasonMalformed},
		{"too large", validOverlayJSON(``) + strings.Repeat(" ", OverlayMaxBytes), OverlayReasonTooLarge},
	} {
		if got, reason := DecodeOverlay([]byte(tc.body)); got != nil || reason != tc.reason {
			t.Errorf("%s: got %+v reason %q, want invalid %q", tc.name, got, reason, tc.reason)
		}
	}
}

// FuzzDecodeOverlay (§8.1): the decoder never panics, and whatever it accepts
// names only the four keys with qualified values and re-encodes to an overlay
// it accepts again (the agent serialises only what it decoded).
func FuzzDecodeOverlay(f *testing.F) {
	f.Add([]byte(validOverlayJSON(`"runtime_recovery":"restore_last_gated","runtime_health_interval":"1m"`)))
	f.Add([]byte(validOverlayJSON(`"allow_peers":"0"`)))
	f.Add([]byte(`{"schema":1}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		o, reason := DecodeOverlay(b)
		if o == nil {
			if reason == "" {
				t.Fatal("refused without a reason")
			}
			return
		}
		for k, v := range o.Keys {
			if !QualifiedPolicyValue(k, v) {
				t.Fatalf("accepted %q = %q", k, v)
			}
		}
		enc, err := EncodeOverlay(o)
		if err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if again, r2 := DecodeOverlay(enc); again == nil {
			t.Fatalf("re-encoded overlay refused: %q", r2)
		}
	})
}

// TestEncodeOverlay_RefusesWhatTheDecoderWould: the encoder is the only writer
// and refuses anything it could not read back.
func TestEncodeOverlay_RefusesWhatTheDecoderWould(t *testing.T) {
	for _, o := range []*Overlay{
		{Schema: 1, Revision: 1, Keys: PolicyValues{"allow_peers": "0"}, RequestID: overlayULID},
		{Schema: 1, Revision: 1, Keys: PolicyValues{KeyRuntimeRecovery: "restore_anything"}, RequestID: overlayULID},
		{Schema: 2, Revision: 1, RequestID: overlayULID},
		{Schema: 1, Revision: 0, RequestID: overlayULID},
	} {
		if b, err := EncodeOverlay(o); err == nil {
			t.Errorf("EncodeOverlay(%+v) = %s, want an error", o, b)
		}
	}
}

// pin values used by the matrix: each is a value config.toml may set, and
// runtime_health_interval's is outside the overlay's preset menu, so a pinned
// value can never be confused with an overlay one.
var matrixPins = map[string]string{
	KeyReconcileOnStartup:    `"converge"`,
	KeyResumeInterruptedGate: `false`,
	KeyRuntimeHealthInterval: `"2m"`,
	KeyRuntimeRecovery:       `"off"`,
}

// overlayTOML renders an overlay value as config.toml would spell it.
func overlayTOML(key, v string) string {
	switch {
	case key == KeyResumeInterruptedGate:
		return v
	case key == KeyRuntimeHealthInterval && v == "off":
		return `"0"`
	}
	return `"` + v + `"`
}

// TestResolvePolicy_Matrix (§8.2): every combination of the closed sets
// (absent included) × each key pinned or not × policy_lock. The expected
// result is computed by handing the equivalent config.toml to the same
// validate: pinned keys keep config.toml's value, a lock keeps all four, and
// otherwise the overlay's value is what validate resolves. ResolvePolicy must
// agree with it on every effective value and on every refusal (resume = true
// with off, recovery without the observer) — it decides nothing itself.
func TestResolvePolicy_Matrix(t *testing.T) {
	sets := map[string][]string{
		KeyReconcileOnStartup:    {"", "off", "converge"},
		KeyResumeInterruptedGate: {"", "true", "false"},
		KeyRuntimeHealthInterval: {"", "off", "1m", "5m", "15m", "1h", "6h", "24h"},
		KeyRuntimeRecovery:       {"", "off", "restore_last_gated"},
	}
	overlays := matrixOverlays(sets)
	checked, refused := 0, 0
	for mask := 0; mask < 16; mask++ {
		for _, lock := range []bool{false, true} {
			base := minimalValid + "\n"
			pinned := map[string]bool{}
			for i, k := range PolicyKeys {
				if mask&(1<<i) != 0 {
					base += k + " = " + matrixPins[k] + "\n"
					pinned[k] = true
				}
			}
			if lock {
				base += "policy_lock = true\n"
			}
			cfg, err := Load(writeConfig(t, base))
			if err != nil {
				// A pin set that config.toml itself refuses (none today) is
				// not a merge case.
				continue
			}
			for _, ov := range overlays {
				checked++
				if checkMatrixCase(t, cfg, base, pinned, lock, ov) {
					refused++
				}
			}
		}
	}
	if checked < 16*2*216 || refused == 0 {
		t.Fatalf("matrix checked %d combinations, %d refusals: it is not exercising the merge", checked, refused)
	}
}

// matrixOverlays is every combination of the closed sets ("" = absent).
func matrixOverlays(sets map[string][]string) []PolicyValues {
	var overlays []PolicyValues
	for _, a := range sets[KeyReconcileOnStartup] {
		for _, b := range sets[KeyResumeInterruptedGate] {
			for _, c := range sets[KeyRuntimeHealthInterval] {
				for _, d := range sets[KeyRuntimeRecovery] {
					overlays = append(overlays, nonEmptyValues(map[string]string{KeyReconcileOnStartup: a, KeyResumeInterruptedGate: b, KeyRuntimeHealthInterval: c, KeyRuntimeRecovery: d}))
				}
			}
		}
	}
	return overlays
}

func nonEmptyValues(m map[string]string) PolicyValues {
	v := PolicyValues{}
	for k, val := range m {
		if val != "" {
			v[k] = val
		}
	}
	return v
}

// matrixOracle is the config.toml the merge must be equivalent to: base,
// plus each unpinned overlay key unless the host locks the policy.
func matrixOracle(t *testing.T, base string, pinned map[string]bool, lock bool, ov PolicyValues) (*Config, error) {
	t.Helper()
	want := base
	for k, v := range ov {
		if !lock && !pinned[k] {
			want += k + " = " + overlayTOML(k, v) + "\n"
		}
	}
	var raw rawConfig
	if _, derr := toml.Decode(want, &raw); derr != nil {
		t.Fatalf("oracle config does not decode: %v\n%s", derr, want)
	}
	return validate(&raw)
}

// checkMatrixCase compares ResolvePolicy with the oracle for one case and
// reports whether it was a refusal.
func checkMatrixCase(t *testing.T, cfg *Config, base string, pinned map[string]bool, lock bool, ov PolicyValues) bool {
	t.Helper()
	exp, expErr := matrixOracle(t, base, pinned, lock, ov)
	got, gotErr := cfg.ResolvePolicy(ov)
	if (expErr != nil) != (gotErr != nil) {
		t.Fatalf("lock=%v pins=%v overlay=%v: ResolvePolicy err %v, validate err %v", lock, pinned, ov, gotErr, expErr)
	}
	if expErr != nil {
		if gotErr.Error() != expErr.Error() {
			t.Errorf("refusal message %q, want the validator's %q", gotErr, expErr)
		}
		return true
	}
	if got.ReconcileOnStartup != exp.ReconcileOnStartup || got.ResumeInterruptedGate != exp.ResumeInterruptedGate ||
		got.RuntimeHealthInterval != exp.RuntimeHealthInterval || got.RuntimeRecovery != exp.RuntimeRecovery {
		t.Fatalf("lock=%v pins=%v overlay=%v: got %v/%v/%v/%v, want %v/%v/%v/%v", lock, pinned, ov,
			got.ReconcileOnStartup, got.ResumeInterruptedGate, got.RuntimeHealthInterval, got.RuntimeRecovery,
			exp.ReconcileOnStartup, exp.ResumeInterruptedGate, exp.RuntimeHealthInterval, exp.RuntimeRecovery)
	}
	// Provenance stays config.toml's; the overlay never shows up as
	// "configured".
	if got.PolicyConfigured != cfg.PolicyConfigured || got.Digest != cfg.Digest {
		t.Fatalf("ResolvePolicy changed the config.toml provenance: %+v / %q", got.PolicyConfigured, got.Digest)
	}
	return false
}

// TestResolvePolicy_NeedsALoadedConfig: a Config not built by Load has no
// config.toml to merge with and refuses rather than inventing one.
func TestResolvePolicy_NeedsALoadedConfig(t *testing.T) {
	if _, err := (&Config{}).ResolvePolicy(PolicyValues{KeyRuntimeRecovery: "off"}); err == nil {
		t.Fatal("ResolvePolicy on a hand-built Config succeeded")
	}
}

// TestLoad_PolicyLock: policy_lock is a boolean, absent means unlocked (owner
// question Q1, decided), and with it every key is pinned.
func TestLoad_PolicyLock(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalValid))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PolicyLock {
		t.Error("policy_lock absent loaded as locked")
	}
	for _, k := range PolicyKeys {
		if cfg.PolicyPinned(k) {
			t.Errorf("%s pinned without config.toml setting it", k)
		}
	}
	locked, err := Load(writeConfig(t, minimalValid+"\npolicy_lock = true\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range PolicyKeys {
		if !locked.PolicyPinned(k) {
			t.Errorf("%s not pinned under policy_lock", k)
		}
	}
	if _, err := Load(writeConfig(t, minimalValid+"\npolicy_lock = \"yes\"\n")); err == nil {
		t.Error("a non-boolean policy_lock loaded")
	}
	pinned, err := Load(writeConfig(t, minimalValid+"\nruntime_recovery = \"off\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !pinned.PolicyPinned(KeyRuntimeRecovery) || pinned.PolicyPinned(KeyRuntimeHealthInterval) {
		t.Error("an explicit config.toml key must pin that key and only that key")
	}
}

func writeOverlay(t *testing.T, stateDir, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(stateDir, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(OverlayPath(stateDir), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadWithState(t *testing.T, extra string) (cfg *Config, state string) {
	t.Helper()
	state = t.TempDir()
	cfg, err := Load(writeConfig(t, minimalValid+fmt.Sprintf("\nstate_dir = %q\n", state)+extra))
	if err != nil {
		t.Fatal(err)
	}
	return cfg, state
}

// TestApplyPolicyOverlay_AtStart (§8.6 and §2.2): none, applied with its
// source, invalid (falls back to config.toml, owner question Q2 decided),
// locked, a pinned key ignored, and a symlink refused.
func TestApplyPolicyOverlay_AtStart(t *testing.T) {
	for _, c := range []struct {
		name string
		fn   func(*testing.T)
	}{
		{"none", overlayAtStartNone},
		{"applied", overlayAtStartApplied},
		{"invalid falls back to config.toml", overlayAtStartInvalidFallsBackToConfigtoml},
		{"merged configuration refused by validate", overlayAtStartMergedConfigurationRefusedByValidate},
		{"locked", overlayAtStartLocked},
		{"symlink", overlayAtStartSymlink},
		{"stray temp file from a killed write is ignored", overlayAtStartStrayTempFileFromAKilledWriteIsIgnored},
	} {
		t.Run(c.name, c.fn)
	}
}

func overlayAtStartNone(t *testing.T) {
	cfg, _ := loadWithState(t, "")
	got := cfg.ApplyPolicyOverlay()
	if got.PolicyOverlay.State != OverlayStateNone || got.RuntimeHealthInterval != 0 {
		t.Errorf("no overlay: %+v", got.PolicyOverlay)
	}
}

func overlayAtStartApplied(t *testing.T) {
	cfg, state := loadWithState(t, "\nreconcile_on_startup = \"off\"\n")
	writeOverlay(t, state, validOverlayJSON(`"runtime_health_interval":"5m","runtime_recovery":"restore_last_gated","reconcile_on_startup":"converge"`))
	got := cfg.ApplyPolicyOverlay()
	st := got.PolicyOverlay
	if st.State != OverlayStateApplied || st.Revision != 3 || st.Reason != "" || !strings.HasPrefix(st.Digest, "sha256:") {
		t.Fatalf("state = %+v", st)
	}
	if got.RuntimeHealthInterval != 5*time.Minute || got.RuntimeRecovery != RecoveryRestoreLastGated {
		t.Errorf("overlay values not in force: %v %v", got.RuntimeHealthInterval, got.RuntimeRecovery)
	}
	// reconcile_on_startup is pinned by config.toml: the overlay's
	// converge must not win.
	if got.ReconcileOnStartup != ReconcileOff || st.Applied[KeyReconcileOnStartup] {
		t.Errorf("a pinned key was overridden: %v, applied %v", got.ReconcileOnStartup, st.Applied)
	}
	if !st.Applied[KeyRuntimeHealthInterval] || !st.Applied[KeyRuntimeRecovery] || len(st.Applied) != 2 {
		t.Errorf("applied = %v", st.Applied)
	}
	if got.PolicyConfigured != cfg.PolicyConfigured {
		t.Error("the overlay leaked into what config.toml is reported to say")
	}
}

func overlayAtStartInvalidFallsBackToConfigtoml(t *testing.T) {
	cfg, state := loadWithState(t, "\nruntime_health_interval = \"2m\"\n")
	writeOverlay(t, state, validOverlayJSON(`"runtime_recovery":"restore_anything"`))
	got := cfg.ApplyPolicyOverlay()
	if got.PolicyOverlay.State != OverlayStateInvalid || got.PolicyOverlay.Reason != OverlayReasonValueNotQualified {
		t.Fatalf("state = %+v", got.PolicyOverlay)
	}
	if got.RuntimeHealthInterval != 2*time.Minute || got.RuntimeRecovery != RecoveryOff || len(got.PolicyOverlay.Applied) != 0 {
		t.Errorf("an invalid overlay changed values: %v %v", got.RuntimeHealthInterval, got.RuntimeRecovery)
	}
}

func overlayAtStartMergedConfigurationRefusedByValidate(t *testing.T) {
	cfg, state := loadWithState(t, "\nresume_interrupted_gate = true\n")
	writeOverlay(t, state, validOverlayJSON(`"reconcile_on_startup":"off"`))
	got := cfg.ApplyPolicyOverlay()
	if got.PolicyOverlay.State != OverlayStateInvalid || got.PolicyOverlay.Reason != OverlayReasonRejectedByValidation {
		t.Fatalf("state = %+v", got.PolicyOverlay)
	}
	if got.ReconcileOnStartup != ReconcileConverge || !got.ResumeInterruptedGate {
		t.Error("a refused merge was half applied")
	}
}

func overlayAtStartLocked(t *testing.T) {
	cfg, state := loadWithState(t, "\npolicy_lock = true\n")
	writeOverlay(t, state, validOverlayJSON(`"runtime_health_interval":"5m"`))
	got := cfg.ApplyPolicyOverlay()
	if got.PolicyOverlay.State != OverlayStateLocked || got.RuntimeHealthInterval != 0 {
		t.Errorf("lock ignored: %+v %v", got.PolicyOverlay, got.RuntimeHealthInterval)
	}
}

func overlayAtStartSymlink(t *testing.T) {
	cfg, state := loadWithState(t, "")
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte(validOverlayJSON(`"runtime_health_interval":"5m"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(state, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, OverlayPath(state)); err != nil {
		t.Fatal(err)
	}
	got := cfg.ApplyPolicyOverlay()
	if got.PolicyOverlay.State != OverlayStateInvalid || got.PolicyOverlay.Reason != OverlayReasonNotRegular || got.RuntimeHealthInterval != 0 {
		t.Errorf("a symlinked overlay was followed: %+v", got.PolicyOverlay)
	}
}

func overlayAtStartStrayTempFileFromAKilledWriteIsIgnored(t *testing.T) {
	cfg, state := loadWithState(t, "")
	writeOverlay(t, state, validOverlayJSON(`"runtime_health_interval":"1h"`))
	if err := os.WriteFile(filepath.Join(state, "policy", ".overlay-123.tmp"), []byte(`{"schema":1,"revis`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := cfg.ApplyPolicyOverlay()
	if got.PolicyOverlay.State != OverlayStateApplied || got.RuntimeHealthInterval != time.Hour {
		t.Errorf("state = %+v", got.PolicyOverlay)
	}
}
