package broker

import (
	"os"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ca"
)

// TestMain seals at the PBKDF2 floor production accepts (ca.MinBundleIterations)
// instead of the production work factor: every materialization seals provider material under the broker KEK (sealHandle → secret.Seal),
// and no test here is about the key-derivation cost. The envelope format, the
// decrypt-side floor check and production's own work factor are unchanged and
// pinned in internal/ca.
func TestMain(m *testing.M) {
	restore := ca.UseTestEncryptIterations(ca.MinBundleIterations)
	code := m.Run()
	restore()
	os.Exit(code)
}
