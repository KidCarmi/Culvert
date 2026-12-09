package surface

import (
	"strings"
	"testing"
	"testing/fstest"
)

// Codex finding B: a registered Go test reference must name a function `go
// test` actually runs: a TestXxx name whose Xxx does not start with a
// lower-case letter, declared as func TestXxx(t *testing.T) with no
// receiver, type parameters or results. A helper, a lower-case suffix or a
// wrong signature is never run (or breaks the build), so it is no evidence.
func TestTestRef_RequiresARunnableGoTest(t *testing.T) {
	const src = `package p

import (
	"testing"
	tt "testing"
)

type T struct{}
type S struct{}

func TestRuns(t *testing.T)            {}
func Test(t *testing.T)                {}
func Test_Underscore(t *testing.T)     {}
func TestÉtat(t *testing.T)            {}
func TestUnnamed(*testing.T)           {}
func TestAliased(x *tt.T)              {}
func TestMain(t *testing.T)            {}
func helperCheck(t *testing.T)         {}
func Testlower(t *testing.T)           {}
func Testélan(t *testing.T)            {}
func TestNoParams()                    {}
func TestTwoParams(t *testing.T, n int) {}
func TestPairNames(a, b *testing.T)    {}
func TestValue(t testing.T)            {}
func TestBench(b *testing.B)           {}
func TestLocalT(t *T)                  {}
func TestOtherPkg(t *S)                {}
func TestResult(t *testing.T) error    { return nil }
func TestGeneric[P any](t *testing.T)  {}
func TestVariadic(t ...*testing.T)     {}
func (S) TestMethod(t *testing.T)      {}
`
	tc := &testChecker{tree: fstest.MapFS{"pkg/a_test.go": {Data: []byte(src)}}}
	for _, name := range []string{"TestRuns", "Test", "Test_Underscore", "TestÉtat", "TestUnnamed", "TestAliased", "TestMain"} {
		if msg := tc.check(TestRef{File: "pkg/a_test.go", Name: name}); msg != "" {
			t.Errorf("positive control %s rejected: %q", name, msg)
		}
	}
	for _, c := range []struct{ name, want string }{
		{"helperCheck", "is not a test function go test runs"},
		{"Testlower", "is not a test function go test runs"},
		{"Testélan", "is not a test function go test runs"},
		{"TestNoParams", "must be func TestNoParams(t *testing.T)"},
		{"TestTwoParams", "must be func TestTwoParams(t *testing.T)"},
		{"TestPairNames", "must be func TestPairNames(t *testing.T)"},
		{"TestValue", "must be func TestValue(t *testing.T)"},
		{"TestBench", "must be func TestBench(t *testing.T)"},
		{"TestLocalT", "must be func TestLocalT(t *testing.T)"},
		{"TestOtherPkg", "must be func TestOtherPkg(t *testing.T)"},
		{"TestResult", "must be func TestResult(t *testing.T)"},
		{"TestGeneric", "must be func TestGeneric(t *testing.T)"},
		{"TestVariadic", "must be func TestVariadic(t *testing.T)"},
		{"TestMethod", "is not defined in pkg/a_test.go"},
	} {
		if msg := tc.check(TestRef{File: "pkg/a_test.go", Name: c.name}); !strings.Contains(msg, c.want) {
			t.Errorf("%s: got %q, want it to contain %q", c.name, msg, c.want)
		}
	}
	// A dot-imported testing package names the type T bare.
	dot := fstest.MapFS{"pkg/d_test.go": {Data: []byte("package p\nimport . \"testing\"\nfunc TestDot(t *T) {}\n")}}
	if msg := (&testChecker{tree: dot}).check(TestRef{File: "pkg/d_test.go", Name: "TestDot"}); msg != "" {
		t.Errorf("dot-imported *T rejected: %q", msg)
	}
}
