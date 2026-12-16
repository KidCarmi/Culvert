// Package halease is the HA fencing-lease primitive (ADR-0005 S1): a single
// cluster-wide lease with a strictly-monotonic epoch (the fencing token),
// arbitrated by a strongly-consistent backend. etcd is the default
// implementation (Etcd); Fake is the in-memory implementation the
// Culvert-side HA logic is unit-tested against.
//
// S1 ships the primitive ONLY — nothing in the runtime consumes it yet.
// S2 wires Acquire into promotion, the keepalive loop, and self-fence;
// S3 stamps the epoch on every write sink; S5 adds flags/compose/GUI.
// Policy decisions (e.g. whether a clean shutdown releases the lease)
// deliberately live in those slices, not here.
package halease

import (
	"context"
	"encoding/json"
	"time"
)

// Status is a point-in-time view of the lease.
type Status struct {
	Holder   string        // current holder's candidate ID ("" = free)
	Epoch    int64         // fencing token; strictly monotonic across the backend's life; 0 = never held
	ValidFor time.Duration // remaining lease time as reported by the backend (0 = free/expired/unknown)
}

// Provider is the backend-agnostic fencing-lease interface (ADR-0005).
// Implementations MUST guarantee:
//
//   - Acquire grants iff the lease is free or expired, and every grant
//     carries an epoch STRICTLY GREATER than any previously granted epoch
//     (the fencing property). When denied, the returned Status describes
//     the current holder.
//   - Renew succeeds iff (holderID, epoch) is still the live lease. A
//     lost/expired/superseded lease returns ok=false with a nil error —
//     loss is an outcome, not an error; errors are reserved for transport
//     failures where the truth is UNKNOWN (callers must fail toward
//     self-fence on both, but may retry transport errors within budget).
//   - Read never mutates state.
//
// The backend — not the caller's wall clock — is the lease-time authority
// (ADR-0005 Finding 3).
type Provider interface {
	// Acquire attempts to take the lease for candidateID.
	Acquire(ctx context.Context, candidateID string) (granted bool, st Status, err error)
	// Renew keepalives the lease previously granted to (holderID, epoch).
	Renew(ctx context.Context, holderID string, epoch int64) (ok bool, validFor time.Duration, err error)
	// Read returns the current lease state.
	Read(ctx context.Context) (Status, error)
	// Close releases client resources. It MUST NOT revoke a held lease —
	// release-on-shutdown is an S2 policy decision, not a primitive.
	Close() error
}

// Previous is what the history key held when a grant was made (ADR-0064 part
// D, "When the gate is armed"). Every grant made through this package also
// puts the history key — a key bound to no lease, so it survives the lease's
// lapse — in the same transaction as the lease key, and reads its previous
// value there. The previous grant's epoch is not stored in the value (a
// transaction cannot know its own revision in advance): it is that value's
// mod revision, which equals the create revision of the lease key the same
// earlier transaction wrote.
type Previous struct {
	// Found: an earlier grant wrote the history key. False on a fresh cluster
	// and on the first grant by a build that writes the key.
	Found bool
	// Holder and Note are what that grant recorded: its candidate ID and the
	// caller's note (the lineage it activated).
	Holder string
	Note   string
	// Epoch is that grant's epoch.
	Epoch int64
	// Malformed: the value could not be decoded (Holder and Note are empty,
	// Epoch is still the grant's). A caller must not read it as its own.
	Malformed bool
	// Unrecorded: the backend refused the history write (an etcd role granted
	// the lease key alone, which was enough before this key existed), so the
	// grant was made without it, exactly as before, and nothing was read.
	// Found is false. Leadership never depends on the history key.
	Unrecorded bool
}

// HistoryAcquirer is a Provider whose grants are recorded in the history key.
// AcquireNoting is Acquire that records note with the grant and returns what
// the history key held before it. A denied acquire writes nothing and returns
// a zero Previous. Acquire is AcquireNoting with an empty note, so every
// grant updates the history key, whichever method made it. A backend that
// refuses the history write still grants, and reports Previous.Unrecorded.
type HistoryAcquirer interface {
	AcquireNoting(ctx context.Context, candidateID, note string) (granted bool, st Status, prev Previous, err error)
}

// historyValue is the history key's stored form.
type historyValue struct {
	Holder string `json:"holder"`
	Note   string `json:"note,omitempty"`
}

func encodeHistory(holder, note string) string {
	b, _ := json.Marshal(historyValue{Holder: holder, Note: note}) //nolint:errchkjson // two strings always marshal
	return string(b)
}

// decodeHistory reads a stored history value written at epoch.
func decodeHistory(raw []byte, epoch int64) Previous {
	var v historyValue
	if err := json.Unmarshal(raw, &v); err != nil || v.Holder == "" {
		return Previous{Found: true, Epoch: epoch, Malformed: true}
	}
	return Previous{Found: true, Holder: v.Holder, Note: v.Note, Epoch: epoch}
}

// Both providers record grants in the history key.
var (
	_ HistoryAcquirer = (*Etcd)(nil)
	_ HistoryAcquirer = (*Fake)(nil)
)
