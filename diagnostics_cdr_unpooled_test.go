package main

import (
	"strings"
	"testing"
)

// withTempCDRRegistry installs an empty in-memory registry holding the named
// instances (enabled as given) and restores the previous one on cleanup.
func withTempCDRRegistry(t *testing.T, enabled map[string]bool) {
	t.Helper()
	prev := cdrInstances
	cdrInstances = &CDRInstanceRegistry{}
	t.Cleanup(func() { cdrInstances = prev })
	for name, on := range enabled {
		en := on
		if _, err := cdrInstances.Add(CDREnrolledInstance{
			Name: name, Endpoint: "127.0.0.1:1", ServerFingerprint: redialTestPin, Enabled: &en,
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func healthyCDRConfig() CDRConfig {
	return CDRConfig{Enabled: true, FailMode: "closed", DefaultProfile: "default"}
}

// One member is pooled and healthy, another enrolled+enabled member was
// skipped at pool build. That used to read enabled-healthy.
func TestCheckCDR_SkippedEnrolledMemberReportsReduced(t *testing.T) {
	up, stop := newPooledFake(t, "up", &fakeSluice{})
	t.Cleanup(stop)
	withTempPool(t, up)
	withTempCDRRegistry(t, map[string]bool{"up": true, "skipped-secret-name": true})
	withActiveCDRConfig(t, healthyCDRConfig())

	got := checkCDR()

	if got.Status != diagWarn || !strings.HasPrefix(got.Message, "enabled-reduced") {
		t.Fatalf("checkCDR() = %s %q, want WARN enabled-reduced", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "1 of 2") {
		t.Errorf("message %q must state 1 of 2 instances", got.Message)
	}
	if !strings.Contains(got.OperatorAction, "not pooled") {
		t.Errorf("action %q must point at the CDR → Instances \"not pooled\" rows", got.OperatorAction)
	}
	if strings.Contains(got.Message+got.OperatorAction, "skipped-secret-name") {
		t.Error("row must not name instances (viewer-visible row)")
	}
}

// Every enabled member was skipped: the row must not tell the operator to
// enroll an instance they already enrolled.
func TestCheckCDR_AllEnrolledSkippedDoesNotSayEnroll(t *testing.T) {
	withTempPool(t)
	withTempCDRRegistry(t, map[string]bool{"a": true, "b": true})
	withActiveCDRConfig(t, healthyCDRConfig())

	got := checkCDR()

	if got.Status != diagFail || !strings.Contains(got.Message, "2 Sluice instance(s) are enrolled") {
		t.Fatalf("checkCDR() = %s %q, want FAIL naming 2 enrolled instances", got.Status, got.Message)
	}
	if strings.Contains(got.OperatorAction, "Enroll at least one") {
		t.Errorf("action %q still asks to enroll an instance", got.OperatorAction)
	}
}

// Negative controls: a disabled instance is not "skipped", and an empty
// registry keeps the original enroll guidance and the healthy reading.
func TestCheckCDR_UnpooledNegativeControls(t *testing.T) {
	t.Run("disabled member is not counted", func(t *testing.T) {
		up, stop := newPooledFake(t, "up", &fakeSluice{})
		t.Cleanup(stop)
		withTempPool(t, up)
		withTempCDRRegistry(t, map[string]bool{"up": true, "off": false})
		withActiveCDRConfig(t, healthyCDRConfig())
		if got := checkCDR(); got.Status != diagOK || got.Message != "enabled-healthy" {
			t.Fatalf("checkCDR() = %s %q, want OK enabled-healthy", got.Status, got.Message)
		}
	})
	t.Run("empty registry keeps enroll guidance", func(t *testing.T) {
		withTempPool(t)
		withTempCDRRegistry(t, nil)
		withActiveCDRConfig(t, healthyCDRConfig())
		got := checkCDR()
		if got.Status != diagFail || !strings.Contains(got.OperatorAction, "Enroll at least one") {
			t.Fatalf("checkCDR() = %s %q / %q, want the original enroll guidance", got.Status, got.Message, got.OperatorAction)
		}
	})
	t.Run("all pooled stays healthy", func(t *testing.T) {
		up, stop := newPooledFake(t, "up", &fakeSluice{})
		t.Cleanup(stop)
		withTempPool(t, up)
		withTempCDRRegistry(t, map[string]bool{"up": true})
		withActiveCDRConfig(t, healthyCDRConfig())
		if got := checkCDR(); got.Status != diagOK {
			t.Fatalf("checkCDR() = %s %q, want OK", got.Status, got.Message)
		}
	})
}
