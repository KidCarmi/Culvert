package surface

import (
	"fmt"
	"sort"
)

// The statement-trace comparison (harness_trace.go builds the traces).
//
// For each base function specialisation, the head must hold a
// specialisation of the same function whose trace keeps every base item, in
// order (a longest common subsequence of the item keys), with a consistent
// renaming of locals: each base local maps to one head local and back, so
// `got := v` added and checked in place of the base's `got` is a rewrite,
// not a rename. A base item the head does not keep is REMOVED OR
// REWRITTEN. A function no longer reached from the registered tests has
// lost every item.
//
// The items the head adds are classified (harness_effect.go), per added
// statement (an added compound statement is one unit with its body):
//   - free: a phase-list element, an engine-constructor field, or an inert
//     statement (it reads, asserts, logs, fails, or writes only locals the
//     base does not use; `x = append(x, <phase-naming element>)` grows a
//     phase list);
//   - free at the producer's tail: a statement with effects in the record
//     producer (the function that builds and returns the assertion record,
//     runMgmtHarness), after its last base statement (only base returns
//     follow), outside any loop or function literal, and writing no base
//     local: every base check of the run has already recorded into the
//     record, which nothing but the record's own methods may write, and the
//     binding cannot be written at all (absolute rules). A new phase is
//     added this way;
//   - refused (a change that needs an approved MGT-001 record): an exit
//     (return, break, continue or goto out of the statement, Skip, Goexit,
//     os.Exit, recover), a write to a local the base uses, and an effect
//     anywhere else, because base evidence runs after it and could observe
//     what it did (the review's fault-conditional fixup).
//
// A matched statement that calls a harness function must call a
// specialisation that preserves the base callee's (a phased call switched
// to another phase is a rewrite). A record method the base does not have is
// refused: a new method of the record can rewrite it.
//
// Churn that needs a record: editing, removing, reordering or re-guarding
// any statement of a reachable harness function; renaming a reachable
// harness function or method; inlining or extracting a helper; any added
// statement with effects outside the producer's tail (including an added
// assertion whose checked expression calls product code or a harness
// function with effects); a new record method. Free: comments, formatting,
// message text of assertions and testing calls, consistent local renames,
// added inert statements, new phases (constants, phase-list elements, new
// fault cases, a phased function called for a new phase), new engine
// fields, new functions reached only from free statements, and a new
// registered test.

// traceProblem is one refused difference: a base item removed or
// rewritten, or an added item the rules refuse.
type traceProblem struct {
	fn, msg string
	removed bool
}

// traceDiff is one base specialisation compared with one head
// specialisation of the same function.
type traceDiff struct {
	base, head *fnTrace
	pairs      [][2]int
	problems   []traceProblem
}

func compareTraces(base, head *harnessPrint) []traceProblem {
	byName := map[string][]*fnTrace{}
	for _, tr := range head.traces {
		byName[tr.name] = append(byName[tr.name], tr)
	}
	ok := map[[2]string]bool{}
	var out []traceProblem
	var best []*traceDiff
	for _, bt := range base.traces {
		cands := byName[bt.name]
		if len(cands) == 0 {
			out = append(out, traceProblem{bt.label(), fmt.Sprintf("is no longer reached from %s's registered tests: its %d statement(s) left the fingerprint (first: %s)",
				HarnessContract, len(bt.items), firstKey(bt)), true})
			continue
		}
		var pick *traceDiff
		for _, ht := range cands {
			d := head.fb.diffTrace(bt, ht)
			ok[[2]string{bt.key, ht.key}] = len(d.problems) == 0
			if pick == nil || len(d.problems) < len(pick.problems) {
				pick = d
			}
		}
		best = append(best, pick)
		out = append(out, pick.problems...)
	}
	for _, d := range best {
		out = append(out, d.callProblems(ok)...)
	}
	return append(out, newRecordMethods(base, head)...)
}

func firstKey(tr *fnTrace) string {
	if len(tr.items) == 0 {
		return "none"
	}
	return tr.items[0].key
}

// callProblems: each matched statement calls specialisations that preserve
// the base's.
func (d *traceDiff) callProblems(ok map[[2]string]bool) []traceProblem {
	var out []traceProblem
	for _, p := range d.pairs {
		bc, hc := d.base.items[p[0]].calls, d.head.items[p[1]].calls
		if len(bc) != len(hc) {
			out = append(out, traceProblem{d.base.label(), "calls different harness functions in " + d.base.items[p[0]].key, true})
			continue
		}
		for i := range bc {
			v, known := ok[[2]string{bc[i], hc[i]}]
			if known && !v {
				out = append(out, traceProblem{d.base.label(), fmt.Sprintf("now calls %s where the base called %s, which it does not preserve: %s", hc[i], bc[i], d.base.items[p[0]].key), true})
			}
		}
	}
	return out
}

// newRecordMethods refuses record methods the base does not have.
func newRecordMethods(base, head *harnessPrint) []traceProblem {
	var out []traceProblem
	for name := range head.fb.recordMethods {
		if !base.fb.recordMethods[name] {
			out = append(out, traceProblem{"record " + head.fb.record, "gains method " + name + ": a new method of the assertion record can rewrite what the checks recorded", false})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].msg < out[j].msg })
	return out
}

// diffTrace compares one base and one head specialisation.
func (b *fpBuilder) diffTrace(bt, ht *fnTrace) *traceDiff {
	d := &traceDiff{base: bt, head: ht, pairs: renameConsistent(bt, ht, lcs(bt.items, ht.items))}
	inBase, inHead := map[int]bool{}, map[int]bool{}
	mapped := map[string]bool{}
	lastBase := -1
	for _, p := range d.pairs {
		inBase[p[0]], inHead[p[1]] = true, true
		for _, n := range ht.items[p[1]].names {
			mapped[n] = true
		}
		if !ht.items[p[1]].isReturn() || ht.items[p[1]].parent != -1 {
			lastBase = max(lastBase, p[1])
		}
	}
	for i, it := range bt.items {
		if !inBase[i] {
			d.problems = append(d.problems, traceProblem{bt.label(), "statement " + it.key, true})
		}
	}
	for i, it := range ht.items {
		if inHead[i] || (it.parent >= 0 && !inHead[it.parent]) {
			continue // matched, or inside an added statement (classified with it)
		}
		if why := b.classifyAdded(ht, it, mapped, i > lastBase); why != "" {
			d.problems = append(d.problems, traceProblem{bt.label(), "added statement " + why + ": " + it.key, false})
		}
	}
	return d
}

// classifyAdded returns why an added unit is refused, or "".
func (b *fpBuilder) classifyAdded(ht *fnTrace, it *traceItem, mapped map[string]bool, afterBase bool) string {
	if it.free {
		return ""
	}
	e := b.newEffectScan(ht.fd, mapped)
	e.run(it.node)
	switch {
	case e.exit != "":
		return e.exit + " (an early exit can skip base evidence)"
	case e.write != "":
		return e.write
	case e.effect == "":
		return ""
	case ht.producer && afterBase && !it.loop:
		return "" // the producer's tail: every base check has recorded
	}
	return e.effect + ", and base evidence runs after it"
}

// lcs returns the index pairs of a longest common subsequence of the item
// keys.
func lcs(a, b []*traceItem) [][2]int {
	n, m := len(a), len(b)
	t := make([][]int32, n+1)
	for i := range t {
		t[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i].key == b[j].key {
				t[i][j] = t[i+1][j+1] + 1
			} else {
				t[i][j] = max(t[i+1][j], t[i][j+1])
			}
		}
	}
	var out [][2]int
	for i, j := 0, 0; i < n && j < m; {
		switch {
		case a[i].key == b[j].key:
			out = append(out, [2]int{i, j})
			i++
			j++
		case t[i+1][j] >= t[i][j+1]:
			i++
		default:
			j++
		}
	}
	return out
}

// renameConsistent keeps the pairs whose locals map consistently (one head
// local per base local and back), in order.
func renameConsistent(bt, ht *fnTrace, pairs [][2]int) [][2]int {
	b2h, h2b := map[string]string{}, map[string]string{}
	var out [][2]int
	for _, p := range pairs {
		bn, hn := bt.items[p[0]].names, ht.items[p[1]].names
		if len(bn) != len(hn) || !consistent(bn, hn, b2h, h2b) {
			continue
		}
		for i := range bn {
			b2h[bn[i]], h2b[hn[i]] = hn[i], bn[i]
		}
		out = append(out, p)
	}
	return out
}

func consistent(bn, hn []string, b2h, h2b map[string]string) bool {
	tb, th := map[string]string{}, map[string]string{}
	for i := range bn {
		if v, ok := b2h[bn[i]]; ok && v != hn[i] {
			return false
		}
		if v, ok := h2b[hn[i]]; ok && v != bn[i] {
			return false
		}
		if v, ok := tb[bn[i]]; ok && v != hn[i] {
			return false
		}
		if v, ok := th[hn[i]]; ok && v != bn[i] {
			return false
		}
		tb[bn[i]], th[hn[i]] = hn[i], bn[i]
	}
	return true
}

// traceLines serialises traces for the record digest.
func traceLines(trs []*fnTrace) []string {
	var out []string
	for _, tr := range trs {
		for i, it := range tr.items {
			out = append(out, fmt.Sprintf("trace %s %d %s", tr.key, i, it.key))
		}
	}
	return out
}

// renderTraceProblems formats trace problems as gate problems (without the
// note on what excuses them).
func renderTraceProblems(ps []traceProblem) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		what := "changed"
		if p.removed {
			what = "removed or rewritten"
		}
		out = append(out, fmt.Sprintf("%s harness evidence %s: %s %s", HarnessContract, what, p.fn, p.msg))
	}
	sort.Strings(out)
	return out
}
