package main

import (
	"encoding/binary"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ca"
)

// productionBundleIterations is internal/ca's production PBKDF2 count, which
// that package pins itself (TestEncryptBundle_WritesProductionIterationsByDefault).
const productionBundleIterations = 600_000

// TestBundleCost_TestMainSealsAtTheDecryptFloor pins TestMain's opt-in: this
// binary seals CA bundles at the lowest count DecryptBundle accepts, and at
// the production count when the release gate asks for a production-cost run
// (CULVERT_TEST_BCRYPT_COST=production; that the gate sets it is
// TestBcryptCost_ReleaseGateRunsAtProductionCost). That no production code can
// lower the count is internal/ca's TestUseTestEncryptIterations_OnlyTestsCallIt.
func TestBundleCost_TestMainSealsAtTheDecryptFloor(t *testing.T) {
	want := uint32(ca.MinBundleIterations)
	if bcryptProductionCostRun() {
		want = productionBundleIterations
	}
	env, err := ca.EncryptBundle([]byte("payload"), []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	// The frozen envelope: 4-byte magic, version byte, big-endian iterations.
	if got := binary.BigEndian.Uint32(env[5:9]); got != want {
		t.Fatalf("sealed at %d iterations, want %d (production-cost run: %v)", got, want, bcryptProductionCostRun())
	}
	pt, err := ca.DecryptBundle(env, []byte("passphrase"))
	if err != nil || string(pt) != "payload" {
		t.Fatalf("DecryptBundle = %q, %v", pt, err)
	}
}
