package execution

import (
	"os"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ca"
)

// TestMain seals at the PBKDF2 floor production accepts (ca.MinBundleIterations)
// instead of the production work factor. Every test that builds a real events
// manager seals a fresh spool DEK (realEvents → spool.New → secret.Seal), and
// at 600k iterations that was 28.6 % of this package's race CPU while no test
// here is about the key-derivation cost. The envelope format, the decrypt-side
// floor check and production's own work factor are unchanged and pinned in
// internal/ca.
func TestMain(m *testing.M) {
	restore := ca.UseTestEncryptIterations(ca.MinBundleIterations)
	code := m.Run()
	restore()
	os.Exit(code)
}
