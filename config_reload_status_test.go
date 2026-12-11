package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resetConfigFileReloadStateForTest(t *testing.T) {
	t.Helper()
	prev := configFileReloadState.Load()
	configFileReloadState.Store(nil)
	t.Cleanup(func() { configFileReloadState.Store(prev) })
}

// The classes come from the real loadFileConfig errors, not hand-written strings.
func TestClassifyConfigFileReloadErr_RealLoaderErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name, path, want string
	}{
		{"missing", filepath.Join(dir, "absent.yaml"), configReloadUnreadable},
		{"unknown key", write("unknown.yaml", "not_a_culvert_key: secret-value\n"), configReloadParse},
		{"bad yaml", write("bad.yaml", "proxy: [unclosed\n"), configReloadParse},
	}
	for _, tc := range cases {
		_, err := loadFileConfig(tc.path)
		if err == nil {
			t.Fatalf("%s: loadFileConfig accepted the file", tc.name)
		}
		if got := classifyConfigFileReloadErr(err); got != tc.want {
			t.Errorf("%s: class = %q, want %q (err %v)", tc.name, got, tc.want, err)
		}
	}
	if got := classifyConfigFileReloadErr(errString("validate /x: bad port")); got != configReloadValidate {
		t.Errorf("validate prefix: class = %q", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestCheckConfigFileReload_States(t *testing.T) {
	resetConfigFileReloadStateForTest(t)

	if c := checkConfigFileReload(); c.Status != diagOK || c.Code != configFileReloadCheckCode {
		t.Fatalf("no reload yet: got %+v", c)
	}

	recordConfigFileReload(configReloadParse)
	c := checkConfigFileReload()
	if c.Status != diagWarn || !strings.Contains(c.Message, "REFUSED") || c.OperatorAction == "" {
		t.Fatalf("refused reload must warn with an action: %+v", c)
	}

	recordConfigFileReload(configReloadNoConfigPath)
	if c := checkConfigFileReload(); c.Status != diagWarn || !strings.Contains(c.Message, "-config") {
		t.Fatalf("no -config path must warn: %+v", c)
	}

	recordConfigFileReload(configReloadApplied)
	if c := checkConfigFileReload(); c.Status != diagOK || !strings.Contains(c.Message, "accepted") {
		t.Fatalf("an accepted reload clears the warning: %+v", c)
	}
}

// The row never carries loader error text (a YAML error can quote file content).
func TestCheckConfigFileReload_NoErrorTextLeaks(t *testing.T) {
	resetConfigFileReloadStateForTest(t)
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("not_a_culvert_key: s3cr3t-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadFileConfig(p)
	if err == nil {
		t.Fatal("expected a load error")
	}
	recordConfigFileReload(classifyConfigFileReloadErr(err))
	c := checkConfigFileReload()
	for _, s := range []string{c.Message, c.OperatorAction} {
		if strings.Contains(s, "s3cr3t") || strings.Contains(s, "not_a_culvert_key") || strings.Contains(s, p) {
			t.Fatalf("row leaks loader detail: %q", s)
		}
	}
}

func TestOperatorContract_IncludesConfigFileReload(t *testing.T) {
	resetConfigFileReloadStateForTest(t)
	recordConfigFileReload(configReloadValidate)
	c := buildOperatorContract()
	for i := range c.Checks {
		if c.Checks[i].Code == configFileReloadCheckCode {
			if c.Checks[i].Status != diagWarn {
				t.Fatalf("status = %q, want warn", c.Checks[i].Status)
			}
			return
		}
	}
	t.Fatal("config_file_reload row missing from the operator contract")
}
