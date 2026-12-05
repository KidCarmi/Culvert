package contracts

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"golang.org/x/mod/modfile"
)

// Execution evidence (Management Surface Contract design §13.8). The static
// check proves a registered test cannot reach a Skip through its own package;
// a skip reached through another package's helper is only visible when the
// test runs. The race lane records `go test -json` (test2json) events, and a
// "skip" for a registered test or ANY of its subtests fails it: a parent
// whose child skipped still reports itself as passing (ASTRA round 2).

// SkipTarget is one registered test whose skip, or a subtest's, is refused.
type SkipTarget struct {
	// Package is the import path of the test's package ("" matches any).
	Package string
	// Name is the top-level test function.
	Name string
	// Source says where the test is registered, for messages.
	Source string
}

// testEvent is the part of a test2json event the check reads.
type testEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
}

// maxEventLine bounds one event line (an Output event can carry a long line).
const maxEventLine = 64 << 20

// SkippedRegistered reads test2json events from r and returns one message per
// skip of a registered test or of any of its subtests (sorted by occurrence),
// and the number of events read. It fails closed: a line that is not a JSON
// test event, or evidence holding no event at all, is an error, because
// unreadable evidence cannot show that nothing skipped.
func SkippedRegistered(r io.Reader, targets []SkipTarget) (skips []string, events int, err error) {
	byName := map[string][]SkipTarget{}
	for _, t := range targets {
		byName[t.Name] = append(byName[t.Name], t)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxEventLine)
	line := 0
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var ev testEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, events, fmt.Errorf("line %d is not a JSON test event: %w", line, err)
		}
		if ev.Action == "" {
			return nil, events, fmt.Errorf("line %d is not a test event (no Action)", line)
		}
		events++
		if ev.Action != "skip" || ev.Test == "" {
			continue
		}
		top, _, _ := strings.Cut(ev.Test, "/")
		for _, t := range byName[top] {
			if t.Package != "" && ev.Package != "" && t.Package != ev.Package {
				continue
			}
			skips = append(skips, fmt.Sprintf("%s %s skipped: registered test %s (%s)", pkgOrUnknown(ev.Package), ev.Test, t.Name, t.Source))
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, events, fmt.Errorf("read events: %w", err)
	}
	if events == 0 {
		return nil, 0, errors.New("no test event: empty evidence proves nothing")
	}
	return skips, events, nil
}

func pkgOrUnknown(p string) string {
	if p == "" {
		return "(package not reported)"
	}
	return p
}

// ImportPathOf returns the import path of the package holding file (a path in
// tree): the module path of the nearest go.mod at or above its directory,
// joined with the directory relative to that module.
func ImportPathOf(tree fs.FS, file string) (string, error) {
	dir := path.Dir(path.Clean(file))
	rel := ""
	for {
		data, err := fs.ReadFile(tree, path.Join(dir, "go.mod"))
		if err == nil {
			mod := modfile.ModulePath(data)
			if mod == "" {
				return "", fmt.Errorf("%s/go.mod has no module path", dir)
			}
			if rel == "" {
				return mod, nil
			}
			return mod + "/" + rel, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("read %s/go.mod: %w", dir, err)
		}
		if dir == "." {
			return "", fmt.Errorf("%s is in no module", file)
		}
		rel = path.Join(path.Base(dir), rel)
		dir = path.Dir(dir)
	}
}
