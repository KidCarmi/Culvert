package surface

import (
	"slices"
	"sort"
	"strings"
)

// Declaration kinds. A declaration id is "<kind>:<component>:<key>".
const (
	KindEnv     = "env"     // an env var read (key: the name, or dynamic@/alias@ site)
	KindEnviron = "environ" // a whole-environment read (key: the enclosing function)
	KindFlag    = "flag"    // a CLI flag (key: <set>:-<name>, or a dynamic/alias site)
	KindFile    = "file"    // a decoded config-file leaf key (key: <tag>:<path>)
	KindRoute   = "route"   // a mux route or a uiRoutes method row
	KindSurface = "surface" // a configSurfaces row
	KindMain    = "main"    // a package main in a product's module
	KindModule  = "module"  // an external module executing in a product binary
	KindProof   = "proof"   // a registry use the read-only proof cannot clear
)

// Decl is one discovered declaration point.
type Decl struct {
	Kind      string
	Component string // product binary that contains it
	Key       string
	Pos       string // file:line relative to the repository; several are comma-separated
	Dynamic   bool   // the key is not a compile-time constant: the site is the key
	Detail    string
	// Doors, for a configSurfaces row, are the operator, admin and backup
	// doors its registry row declares (discover_surface_doors.go); empty
	// when it declares none.
	Doors []string
	// Variants lists the build variants that declare it ("; "-separated,
	// sorted; variants.go); empty for a declaration of a deployment artifact.
	Variants string
	// Store, Governor and Secret are set by the JSON store channel
	// (discover_jsonstore.go): the persisted store a key is read from, the
	// configSurfaces surface declaration that governs it, and whether it
	// carries secret material.
	Store    string
	Governor string
	Secret   bool
}

// ID is the stable identity a manifest claims.
func (d Decl) ID() string { return d.Kind + ":" + d.Component + ":" + d.Key }

// detailUIRoutes marks a route declaration extracted from the uiRoutes table.
const detailUIRoutes = "uiRoutes"

// dedupe sorts decls by id and merges duplicates, keeping every distinct
// position in sorted order so the output is deterministic.
func dedupe(in []Decl) []Decl {
	sort.SliceStable(in, func(i, j int) bool { return in[i].ID() < in[j].ID() })
	var out []Decl
	for i := range in {
		if len(out) > 0 && out[len(out)-1].ID() == in[i].ID() {
			last := &out[len(out)-1]
			last.Pos = mergePositions(last.Pos, in[i].Pos)
			last.Doors = mergeDoors(last.Doors, in[i].Doors)
			if newVariant(last.Variants, in[i].Variants) {
				// Another build variant's reading of one JSON store key:
				// secret material in any variant is secret, and a
				// configSurfaces row governs it only if every variant binds
				// it to the same row. Within one variant the first reading
				// stands, as the JSON store channel defines.
				last.Secret = last.Secret || in[i].Secret
				if last.Governor != in[i].Governor {
					last.Governor = ""
				}
			}
			last.Variants = mergeList(last.Variants, in[i].Variants, "; ")
			continue
		}
		out = append(out, in[i])
	}
	return out
}

func mergePositions(a, b string) string { return mergeList(a, b, ", ") }

// newVariant reports whether the variants of a duplicate declaration add one
// the merged declaration does not have yet (dedupe sorts stably, so each
// load's readings of an ID stay in load order).
func newVariant(have, add string) bool {
	if add == "" {
		return false
	}
	got := strings.Split(have, "; ")
	for _, v := range strings.Split(add, "; ") {
		if !slices.Contains(got, v) {
			return true
		}
	}
	return false
}

// mergeList merges two sep-separated lists into one sorted list of distinct
// entries.
func mergeList(a, b, sep string) string {
	seen := map[string]bool{}
	var all []string
	for _, p := range append(strings.Split(a, sep), strings.Split(b, sep)...) {
		if p != "" && !seen[p] {
			seen[p] = true
			all = append(all, p)
		}
	}
	sort.Strings(all)
	return strings.Join(all, sep)
}

func set(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// missingFrom returns the entries of base absent from head, in base order.
func missingFrom(base, head []string) []string {
	in := set(head)
	var missing []string
	for _, b := range base {
		if !in[b] {
			missing = append(missing, b)
		}
	}
	return missing
}

func uniqSorted(xs []string) []string {
	sort.Strings(xs)
	var out []string
	for i, x := range xs {
		if i == 0 || x != xs[i-1] {
			out = append(out, x)
		}
	}
	return out
}
