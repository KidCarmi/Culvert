package surface

import (
	"bytes"
	"go/printer"
	"go/token"
	"testing"
)

const cacheSrcA = "package dep\n\nvar T = []int{1, 2, 3}\n\nfunc F() int { return len(T) }\n"

func printed(t *testing.T, fset *token.FileSet, src string, name string) string {
	t.Helper()
	f, err := parseOutside(fset, name, []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, f); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The same file, by name and content, is parsed once: the second load gets
// the same tree.
func TestParseOutside_SameFileIsParsedOnce(t *testing.T) {
	name := t.TempDir() + "/dep.go"
	a, err := parseOutside(outsideParseFset, name, []byte(cacheSrcA))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseOutside(outsideParseFset, name, []byte(cacheSrcA))
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("the same file was parsed twice")
	}
}

// Negative control: changed content under the same name is parsed again,
// never served from the cache.
func TestParseOutside_ChangedContentIsParsedAgain(t *testing.T) {
	name := t.TempDir() + "/dep.go"
	changed := cacheSrcA + "\nfunc G() {}\n"
	if printed(t, outsideParseFset, cacheSrcA, name) == printed(t, outsideParseFset, changed, name) {
		t.Fatal("changed content was served from the cache")
	}
}

// A cached tree is exactly the uncached stripped tree.
func TestParseOutside_CachedTreeIsTheStrippedTree(t *testing.T) {
	name := t.TempDir() + "/dep.go"
	_ = printed(t, outsideParseFset, cacheSrcA, name)
	cached := printed(t, outsideParseFset, cacheSrcA, name) // the hit
	fresh := token.NewFileSet()
	f, err := parseOutsideUncached(fresh, name, []byte(cacheSrcA))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := printer.Fprint(&b, fresh, f); err != nil {
		t.Fatal(err)
	}
	if cached != b.String() {
		t.Fatalf("cached tree differs from the stripped tree:\n%s\n---\n%s", cached, b.String())
	}
	if bytes.Contains(b.Bytes(), []byte("return len")) || bytes.Contains(b.Bytes(), []byte("1, 2, 3")) {
		t.Fatalf("the tree was not stripped:\n%s", b.String())
	}
}

// A caller with its own file set is never given a cached tree, whose
// positions would not resolve there.
func TestParseOutside_ForeignFileSetIsNotCached(t *testing.T) {
	name := t.TempDir() + "/dep.go"
	shared, err := parseOutside(outsideParseFset, name, []byte(cacheSrcA))
	if err != nil {
		t.Fatal(err)
	}
	own := token.NewFileSet()
	f, err := parseOutside(own, name, []byte(cacheSrcA))
	if err != nil {
		t.Fatal(err)
	}
	if f == shared || own.File(f.Pos()) == nil {
		t.Fatal("a foreign file set got a tree positioned in the shared one")
	}
}
