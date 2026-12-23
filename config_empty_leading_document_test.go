package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Nightly QA (edge case): a config.yaml whose settings follow an empty
// leading YAML document must not boot on all-defaults.
//
// loadFileConfig tolerates io.EOF from the decoder so an empty or
// comment-only file boots like no -config at all
// (config_empty_file_test.go). goccy/go-yaml also reports io.EOF — and its
// parser yields a single nil-body document — for a file that opens with an
// empty document and carries its real settings after a second "---":
//
//	---
//	---
//	default_action: deny
//
// That shape is what templating tools emit when a guarded header block
// renders empty. Before the fix the whole file was dropped without a word:
// the proxy booted on defaults (default_action unset, so allow-with-no-rules)
// while the operator's file said deny. The tolerance must hold only for a
// file that genuinely has no settings; anything else must load or fail loudly.
func TestLoadFileConfig_SettingsAfterEmptyLeadingDocumentNotDropped(t *testing.T) {
	for name, body := range map[string]string{
		"empty doc then settings":        "---\n---\ndefault_action: deny\n",
		"comment-only doc then settings": "---\n# header\n---\ndefault_action: deny\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			fc, err := loadFileConfig(path)
			if err != nil {
				return // refusing to boot is an acceptable, loud outcome
			}
			if fc.DefaultAction != "deny" {
				t.Fatalf("loadFileConfig(%q) = DefaultAction %q with nil error; the file's settings were silently dropped and the proxy would boot on defaults", body, fc.DefaultAction)
			}
		})
	}
}

// Negative control: files that really carry no settings — including bare
// document markers and directives — keep booting on defaults.
func TestLoadFileConfig_MarkerOnlyFilesStillBootOnDefaults(t *testing.T) {
	for _, body := range []string{"---\n", "---\n...\n", "---\n---\n", "--- # empty\n# nothing\n", "%YAML 1.2\n---\n"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		fc, err := loadFileConfig(path)
		if err != nil {
			t.Fatalf("loadFileConfig(%q) = %v, want nil error", strings.TrimSpace(body), err)
		}
		if fc.DefaultAction != "" || fc.Proxy.Port != 0 {
			t.Fatalf("loadFileConfig(%q) = %+v, want all-zero defaults", body, fc)
		}
	}
}
