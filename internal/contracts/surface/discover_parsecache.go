package surface

import (
	"crypto/sha256"
	"go/ast"
	"go/token"
	"sync"
)

// outsideParseFset is the file set of every discovery load in the process.
// A load used to get a fresh file set; sharing one lets a stripped file
// outside the checkout (the standard library, the module cache) be parsed
// once per process instead of once per load. token.FileSet is safe for
// concurrent use, and Pos values stay unique across loads.
var outsideParseFset = token.NewFileSet()

// outsideParsed memoizes parseOutsideUncached by file name and content
// digest. A file inside the checkout is never cached: it is parsed whole,
// and a fixture or a pull request changes it.
//
// Sharing an *ast.File between loads is sound because nothing writes to it
// after parseOutsideUncached returns: the stripping happens before the file
// enters the cache, go/types and go/packages only read syntax, and
// SkipObjectResolution leaves no ast.Scope to fill. Each load keeps its own
// types.Info, keyed by these shared nodes.
var outsideParsed sync.Map // parseKey -> *parsedOutside

type parseKey struct {
	name   string
	digest [sha256.Size]byte
}

type parsedOutside struct {
	once sync.Once
	f    *ast.File
	err  error
}

func parseOutside(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
	if fset != outsideParseFset {
		// A cached file's positions resolve only in the shared file set.
		return parseOutsideUncached(fset, filename, src)
	}
	v, _ := outsideParsed.LoadOrStore(parseKey{filename, sha256.Sum256(src)}, &parsedOutside{})
	p := v.(*parsedOutside)
	p.once.Do(func() { p.f, p.err = parseOutsideUncached(fset, filename, src) })
	return p.f, p.err
}
