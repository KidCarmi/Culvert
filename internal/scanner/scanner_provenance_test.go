package scanner

// scanner_provenance_test.go — CLU-010 (Codex review of 98afc92 on #2192):
// the DPI patterns and the bypass hosts share one file. Saving the file for a
// bypass-host change must not turn patterns that were never restored into a
// parsed, authoritative empty list on the next restart, which a control plane
// would publish as dpi_patterns: [] and wipe every data plane's patterns.

import (
	"os"
	"path/filepath"
	"testing"
)

func provenanceReload(t *testing.T, path string) *ContentScanner {
	t.Helper()
	s := New(1 << 20)
	if err := s.Load(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	return s
}

func TestProvenance_BypassOnlySavesKeepUnrestoredPatternsUnproven(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hosts [][]string // successive bypass-host lists, each followed by Save
	}{
		{"bypass added", [][]string{{"a.example"}}},
		{"bypass added then cleared", [][]string{{"a.example"}, nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "content_scan.json")
			s := New(1 << 20)
			if err := s.Load(path); err != nil { // missing file: nothing restored
				t.Fatal(err)
			}
			if s.EmptyAuthoritative() {
				t.Fatal("control: a missing file loaded as authoritative patterns")
			}
			for _, h := range tc.hosts {
				s.SetBypassHosts(h)
				if err := s.Save(); err != nil {
					t.Fatal(err)
				}
			}
			if s.EmptyAuthoritative() {
				t.Error("a bypass-host change made the unrestored patterns authoritative in this process")
			}
			got := provenanceReload(t, path)
			if got.EmptyAuthoritative() {
				data, _ := os.ReadFile(path)
				t.Errorf("after a bypass-only save the restart reads the unrestored patterns as an authoritative empty list; file: %s", data)
			}
			if want := len(tc.hosts[len(tc.hosts)-1]); len(got.BypassHosts()) != want {
				t.Errorf("bypass hosts after restart = %v, want %d", got.BypassHosts(), want)
			}
		})
	}
}

// A deliberate clear stays a clear across the shared file: the positive
// controls for the rule above.
func TestProvenance_DeliberatePatternClearSurvivesRestart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hosts  []string
		viaSet bool // cleared with Set(nil), which earlier builds saved as null
	}{
		{"with bypass hosts", []string{"a.example"}, false},
		{"without bypass hosts", nil, false},
		{"Set(nil) with bypass hosts", []string{"a.example"}, true},
		{"Set(nil) without bypass hosts", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "content_scan.json")
			s := New(1 << 20)
			if err := s.Load(path); err != nil {
				t.Fatal(err)
			}
			if err := s.Add("secret-[0-9]+"); err != nil {
				t.Fatal(err)
			}
			if !s.Remove("secret-[0-9]+") {
				t.Fatal("control: Remove found nothing")
			}
			if tc.viaSet {
				if err := s.Set(nil); err != nil {
					t.Fatal(err)
				}
			}
			s.SetBypassHosts(tc.hosts)
			if err := s.Save(); err != nil {
				t.Fatal(err)
			}
			got := provenanceReload(t, path)
			if len(got.List()) != 0 || !got.EmptyAuthoritative() {
				data, _ := os.ReadFile(path)
				t.Errorf("a deliberate clear did not survive the restart as an authoritative empty list (n=%d auth=%v); file: %s",
					len(got.List()), got.EmptyAuthoritative(), data)
			}
		})
	}
}

// Files on disk: an explicit [] (legacy array or envelope) is a parsed empty
// list. A null or absent pattern list restored nothing: earlier builds wrote
// null both for a clear and for patterns that were never restored, and the
// two cannot be told apart, so null keeps data planes' copies (the next
// deliberate pattern change proves the list again).
func TestProvenance_FileForms(t *testing.T) {
	for _, tc := range []struct {
		body string
		auth bool
	}{
		{`[]`, true},
		{`null`, false},
		{`{"patterns":[],"bypass_hosts":["a.example"]}`, true},
		{`{"patterns":["x"],"bypass_hosts":["a.example"]}`, true},
		{`{"patterns":null,"bypass_hosts":["a.example"]}`, false},
		{`{"bypass_hosts":["a.example"]}`, false},
	} {
		path := filepath.Join(t.TempDir(), "content_scan.json")
		if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := provenanceReload(t, path).EmptyAuthoritative(); got != tc.auth {
			t.Errorf("%s: authoritative = %v, want %v", tc.body, got, tc.auth)
		}
	}
}
