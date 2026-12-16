package catoverride

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestEmptyAuthoritative_LoadOutcomes (CLU-010): only an existing file that
// parsed and validated makes an empty override set authoritative.
func TestEmptyAuthoritative_LoadOutcomes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	unreadable := filepath.Join(dir, "unreadable.json")
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		want       bool
	}{
		{"missing file", filepath.Join(dir, "missing.json"), false},
		{"unreadable path", unreadable, false},
		{"corrupt file", write("corrupt.json", "{not json"), false},
		{"schema too new", write("newer.json", `{"schema_version":99,"overrides":{}}`), false},
		{"parsed empty file", write("empty.json", `{"schema_version":1,"overrides":{}}`), true},
	} {
		s := New()
		_ = s.Load(tc.path)
		if got := s.EmptyAuthoritative(); got != tc.want {
			t.Errorf("%s: EmptyAuthoritative = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestEmptyAuthoritative_Replacements: a committed replacement that CHANGES
// the set proves it (CLU-010 R1); an empty set written over an unproven empty
// one proves nothing and writes no file (R2); a durable replacement rolled
// back on persist failure rolls the signal back.
func TestEmptyAuthoritative_Replacements(t *testing.T) {
	s := New()
	path := filepath.Join(t.TempDir(), "overrides.json")
	s.SetPathForTest(path)
	one := Overrides{Tombstones: []string{"suppressed.example"}}
	prev := writeFile
	writeFile = func(string, []byte, os.FileMode) error { return errors.New("injected persistence failure") }
	t.Cleanup(func() { writeFile = prev })
	if _, err := s.ReplaceAllDurable(nil, one, testRevOf); !errors.Is(err, ErrPersist) {
		t.Fatalf("persist failure = %v, want ErrPersist", err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("a durable replacement rolled back on persist failure left the empty set authoritative")
	}
	writeFile = prev
	if _, err := s.ReplaceAllDurable(nil, Overrides{}, testRevOf); err != nil {
		t.Fatalf("ReplaceAllDurable: %v", err)
	}
	if s.EmptyAuthoritative() {
		t.Fatal("an empty set written over an unproven empty one is authoritative (R1)")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("an unproven empty set was written to disk (R2): stat err = %v", err)
	}
	if _, err := s.ReplaceAllDurable(nil, one, testRevOf); err != nil {
		t.Fatalf("ReplaceAllDurable: %v", err)
	}
	if _, err := s.ReplaceAllDurable(nil, Overrides{}, testRevOf); err != nil {
		t.Fatalf("ReplaceAllDurable: %v", err)
	}
	if !s.EmptyAuthoritative() {
		t.Error("a committed durable clear is not authoritative")
	}
	reloaded := New()
	if err := reloaded.Load(path); err != nil || !reloaded.EmptyAuthoritative() {
		t.Errorf("a restart after a durable clear: err=%v EmptyAuthoritative=%v, want an authoritative empty set", err, reloaded.EmptyAuthoritative())
	}
	bulk := New()
	if err := bulk.ReplaceAll(Overrides{}); err != nil {
		t.Fatalf("ReplaceAll: %v", err)
	}
	if bulk.EmptyAuthoritative() {
		t.Error("a bulk install of an empty set over an unproven empty one is authoritative (R1)")
	}
	if err := bulk.ReplaceAll(one); err != nil {
		t.Fatalf("ReplaceAll: %v", err)
	}
	if err := bulk.ReplaceAll(Overrides{}); err != nil {
		t.Fatalf("ReplaceAll: %v", err)
	}
	if !bulk.EmptyAuthoritative() {
		t.Error("a bulk clear of a non-empty set is not authoritative")
	}
}
