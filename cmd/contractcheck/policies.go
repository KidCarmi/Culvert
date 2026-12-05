package main

import (
	"context"
	"fmt"
	"os/exec"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KidCarmi/Culvert/internal/contracts/surface"
)

// basePolicies reads the standing-policy rule's inputs from the BASE commit
// only (design §16.2 rule 2): every entry under contracts/standing-policies
// with its git mode, the base commit's committer date (which can only
// invalidate a policy; the live clock -today authorizes) and
// the go.sum of each base product module. Nothing is read from the working
// tree, so a policy the pull request adds or edits authorizes nothing in its
// own run.
func basePolicies(b *gitBase, baseManifest []byte) (*surface.PolicyInput, error) {
	in := &surface.PolicyInput{BaseGoSum: map[string][]byte{}}
	date, err := commitDate(b.commit)
	if err != nil {
		return nil, err
	}
	in.BaseDate = date
	for _, p := range b.under(surface.StandingPoliciesDir) {
		e := b.entries[p]
		data, err := b.ReadFile(p)
		if err != nil {
			return nil, err
		}
		in.Files = append(in.Files, surface.PolicyFile{Path: p, Mode: e.Mode, Data: data})
	}
	if baseManifest == nil {
		return in, nil
	}
	m, err := surface.ParseManifest(baseManifest)
	if err != nil {
		return in, nil //nolint:nilerr // the manifest problem is reported by the contract itself; no products, no sums
	}
	for _, pr := range m.Products {
		sum := path.Join(path.Clean(pr.ModuleDir), "go.sum")
		if data, err := b.ReadFile(sum); err == nil {
			in.BaseGoSum[pr.ModuleDir] = data
		}
	}
	return in, nil
}

// under lists the base entries below dir, sorted.
func (b *gitBase) under(dir string) []string {
	var out []string
	for p := range b.entries {
		if strings.HasPrefix(p, dir+"/") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// commitDate is commit's committer date as YYYY-MM-DD in UTC.
func commitDate(commit string) (string, error) {
	out, err := exec.CommandContext(context.Background(), "git", "show", "-s", "--format=%ct", commit).Output() // #nosec G204 G702 -- fixed binary, no shell; a resolved commit id
	if err != nil {
		return "", fmt.Errorf("surface: read the base commit date: %w", err)
	}
	secs, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return "", fmt.Errorf("surface: base commit date %q: %w", strings.TrimSpace(string(out)), err)
	}
	return time.Unix(secs, 0).UTC().Format("2006-01-02"), nil
}
