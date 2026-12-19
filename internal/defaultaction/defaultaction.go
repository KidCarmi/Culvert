package defaultaction

import "sync/atomic"

// Action is a decided default action. Its value is the word's bit 0.
type Action uint64

const (
	// Deny refuses a request that matches no rule (zero trust).
	Deny Action = 0
	// Allow passes a request that matches no rule (initial setup).
	Allow Action = 1
)

// String returns "allow" or "deny".
func (a Action) String() string {
	if a == Allow {
		return "allow"
	}
	return "deny"
}

// Decide validates a stored or submitted default action. It is pure: it
// reads and writes nothing. "allow" decides Allow and "deny" decides Deny;
// every other string decides Deny and is reported non-canonical. What a
// non-canonical value means for a door, and what an empty one means, is the
// caller's decision; none may enforce anything but the decided Deny.
func Decide(raw string) (action Action, noncanonical bool) {
	switch raw {
	case "allow":
		return Allow, false
	case "deny":
		return Deny, false
	}
	return Deny, true
}

// Word is the live default action. The zero value is deny at revision 0.
// It must not be copied after first use.
type Word struct {
	v atomic.Uint64
}

// Load returns the packed word: the action in bit 0 and the set counter
// above it. Equal words mean no Set happened in between.
func (w *Word) Load() uint64 { return w.v.Load() }

// Allows reports whether the current action is Allow, in one atomic load.
func (w *Word) Allows() bool { return w.v.Load()&1 == 1 }

// Action returns the current action, in one atomic load.
func (w *Word) Action() Action { return Action(w.v.Load() & 1) }

// Set publishes a and returns the word it published, which is strictly
// greater than every word published before it. A caller can fence state
// that is valid only until the next Set on the returned word.
// Only exactly Allow allows: any other Action value publishes deny.
func (w *Word) Set(a Action) uint64 {
	var allow uint64
	if a == Allow {
		allow = 1
	}
	for {
		old := w.v.Load()
		next := ((old>>1)+1)<<1 | allow
		if w.v.CompareAndSwap(old, next) {
			return next
		}
	}
}
