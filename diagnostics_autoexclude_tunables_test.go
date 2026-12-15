package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/autoexclude"
)

func autoExcludeRefusedRows() []OperatorContractCheck {
	var out []OperatorContractCheck
	for _, c := range buildOperatorContract().Checks {
		if c.Code == autoExcludeTunablesRefusedCode {
			out = append(out, c)
		}
	}
	return out
}

// loadAutoExcludeSettings runs the real settings load against body with
// fresh tunables state, restoring the recorded refusal afterwards.
func loadAutoExcludeSettings(t *testing.T, body string) {
	t.Helper()
	prev := autoExcludeTunablesRefused.Load()
	t.Cleanup(func() { autoExcludeTunablesRefused.Store(prev) })
	swapAutoExclude(t, autoexclude.Config{})
	path := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, path)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	LoadAdminSettings(path)
}

func TestDiagnostics_AutoExcludeTunablesRefused_Warns(t *testing.T) {
	loadAutoExcludeSettings(t, `{"autoexclude_tunables_saved":true,"autoexclude_confirm_n":1,"autoexclude_max_entries":500}`)
	if got := currentAutoExcludeTunables(); got != defaultAutoExcludeTunables() {
		t.Fatalf("enforcement changed: refused set applied: %+v", got)
	}
	rows := autoExcludeRefusedRows()
	if len(rows) != 1 {
		t.Fatalf("want one %s row, got %d", autoExcludeTunablesRefusedCode, len(rows))
	}
	r := rows[0]
	if r.Status != diagWarn {
		t.Errorf("status = %q, want warn", r.Status)
	}
	for _, want := range []string{"REFUSED", "confirm_n=1", "defaults are in effect"} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("message lacks %q: %s", want, r.Message)
		}
	}
	if !strings.Contains(r.OperatorAction, "Cache tuning") {
		t.Errorf("action does not name the GUI surface: %s", r.OperatorAction)
	}

	// A valid save from the panel applies the set and clears the row.
	if w := callTunables(RoleAdmin, http.MethodPut, customTunables); w.Code != http.StatusOK {
		t.Fatalf("PUT: got %d (%s)", w.Code, w.Body)
	}
	if rows := autoExcludeRefusedRows(); len(rows) != 0 {
		t.Fatalf("a valid save must clear the row, got %+v", rows)
	}
}

func TestDiagnostics_AutoExcludeTunablesRefused_NoRow(t *testing.T) {
	for name, body := range map[string]string{
		"never-saved": `{}`,
		"valid-saved": `{"autoexclude_tunables_saved":true,"autoexclude_confirm_n":4}`,
	} {
		t.Run(name, func(t *testing.T) {
			// A prior refusal must not survive a load that has nothing to refuse.
			noteAutoExcludeTunablesRefused(os.ErrInvalid)
			loadAutoExcludeSettings(t, body)
			if rows := autoExcludeRefusedRows(); len(rows) != 0 {
				t.Fatalf("want no row, got %+v", rows)
			}
		})
	}
}

func TestDiagnostics_AutoExcludeTunablesRefused_BoundsReason(t *testing.T) {
	prev := autoExcludeTunablesRefused.Load()
	t.Cleanup(func() { autoExcludeTunablesRefused.Store(prev) })
	noteAutoExcludeTunablesRefused(&os.PathError{Op: strings.Repeat("x", 400) + "\nforged", Path: "p", Err: os.ErrInvalid})
	rows := autoExcludeRefusedRows()
	if len(rows) != 1 {
		t.Fatalf("want one row, got %d", len(rows))
	}
	if m := rows[0].Message; strings.Contains(m, "\n") || strings.Contains(m, strings.Repeat("x", autoExcludeTunablesRefusedMax+1)) {
		t.Errorf("reason not bounded/sanitized: %s", m)
	}
}
