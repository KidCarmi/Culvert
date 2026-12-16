package main

// ADR-0064 part D6c: the lease acquires whose arming decision is not yet
// durable.
//
// A lease grant replaces the history key in the same transaction that reads
// its previous value (internal/halease), so the evidence a lease resume arms
// on (another node was granted the lease after this one) is gone from etcd
// the moment the grant is made. If the decision it implies is then lost — the
// gate write fails and the resume is refused, the process crashes, or a lease
// recovery takes the grant and decides nothing — the next grant finds only
// this node's own entry and would not arm. So before such an acquire this node
// durably records the lineage the grant will name as pending, and clears the
// record only once a decision is durable. A later grant whose history names a
// pending lineage of this node arms: that earlier grant's evidence is lost, so
// nothing says no one else led (fail closed). A pending record that cannot be
// written means the acquire is not made, so the evidence stays in etcd.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/KidCarmi/Culvert/internal/ancestry"
)

const haLeasePendingFile = "ha_lease_pending.json"

// haLeasePendingMax bounds the stored set. A set that would exceed it stores
// overflow instead, and every later resume after its own grant arms until a
// decision clears it.
const haLeasePendingMax = 32

// errLeasePendingNotPersisted: the pending record could not be written, so the
// acquire must not be made.
var errLeasePendingNotPersisted = errors.New("lease acquire: pending arming decision not persisted")

// leasePendingStored is the stored form.
type leasePendingStored struct {
	V        int      `json:"v"`
	Pending  []string `json:"pending,omitempty"`
	Overflow bool     `json:"overflow,omitempty"`
}

// leasePending is the in-memory set. Its zero value is empty.
type leasePending struct {
	lineages []ancestry.Lineage
	overflow bool
	// unreadable: the stored record could not be read, so any earlier grant
	// of this node may be undecided.
	unreadable bool
}

func (p leasePending) holds(text string) bool {
	if p.overflow || p.unreadable {
		return true
	}
	l, err := ancestry.ParseLineage(text)
	if err != nil {
		return false
	}
	for _, x := range p.lineages {
		if x == l {
			return true
		}
	}
	return false
}

func leasePendingPathFor(gatePath string) string {
	return filepath.Join(filepath.Dir(gatePath), haLeasePendingFile)
}

// decodeLeasePending reads the stored form strictly.
func decodeLeasePending(data []byte) (leasePending, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s leasePendingStored
	if err := dec.Decode(&s); err != nil {
		return leasePending{}, err
	}
	if s.V != 1 {
		return leasePending{}, fmt.Errorf("lease pending record: version %d", s.V)
	}
	if len(s.Pending) > haLeasePendingMax {
		return leasePending{}, fmt.Errorf("lease pending record: %d entries", len(s.Pending))
	}
	p := leasePending{overflow: s.Overflow}
	for _, t := range s.Pending {
		l, err := ancestry.ParseLineage(t)
		if err != nil || l.IsZero() {
			return leasePending{}, fmt.Errorf("lease pending record: lineage %q", t)
		}
		p.lineages = append(p.lineages, l)
	}
	return p, nil
}

func encodeLeasePending(p leasePending) ([]byte, error) {
	s := leasePendingStored{V: 1, Overflow: p.overflow}
	for _, l := range p.lineages {
		s.Pending = append(s.Pending, l.String())
	}
	return json.Marshal(s)
}

// loadPendingLocked reads the pending record beside the gate. Caller holds
// g.mu. A missing file is empty; an unreadable one counts every earlier grant
// of this node as undecided.
func (g *publicationGate) loadPendingLocked() {
	g.pending = leasePending{}
	data, err := os.ReadFile(leasePendingPathFor(g.path))
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		p, derr := decodeLeasePending(data)
		if derr == nil {
			g.pending = p
			return
		}
		err = derr
	}
	g.pending.unreadable = true
	logger.Printf("HA: lease pending record unreadable (%v) — the next lease resume after this node's own grant arms the publication gate", err)
}

// writePendingLocked stores p. Caller holds g.mu.
func (g *publicationGate) writePendingLocked(p leasePending) error {
	if g.path == "" {
		return nil
	}
	data, err := encodeLeasePending(p)
	if err != nil {
		return err
	}
	path := leasePendingPathFor(g.path)
	if err := publishGateWriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// notePending records l as a lineage whose lease grant is about to be made
// with no durable arming decision yet. It returns an error when the record
// cannot be written: the caller must not acquire. A zero l, or a gate with no
// persistence, records nothing (no lineage is recorded there either).
func (g *publicationGate) notePending(l ancestry.Lineage) error {
	if l.IsZero() {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.path == "" {
		return nil
	}
	if g.pending.holds(l.String()) && !g.pending.unreadable {
		return nil // already recorded (or overflow): nothing to write
	}
	next := leasePending{overflow: g.pending.overflow || g.pending.unreadable}
	next.lineages = append(next.lineages, g.pending.lineages...)
	if !next.overflow {
		if len(next.lineages) >= haLeasePendingMax {
			next.lineages, next.overflow = nil, true
		} else {
			next.lineages = append(next.lineages, l)
		}
	}
	if err := g.writePendingLocked(next); err != nil {
		return fmt.Errorf("%w (lineage %s): %w", errLeasePendingNotPersisted, l, err)
	}
	g.pending = next
	return nil
}

// pendingHolds reports whether a history note names an undecided grant.
func (g *publicationGate) pendingHolds(note string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pending.holds(note)
}

// resolvePending clears the record once a lease resume's arming decision is
// durable (armed, or decided not to). Best effort: a record left behind only
// makes a later resume arm.
func (g *publicationGate) resolvePending() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.pending.lineages) == 0 && !g.pending.overflow && !g.pending.unreadable {
		return
	}
	if err := g.writePendingLocked(leasePending{}); err != nil {
		logger.Printf("HA: lease pending record not cleared (%v) — a later lease resume arms the publication gate", err)
		return
	}
	g.pending = leasePending{}
}
