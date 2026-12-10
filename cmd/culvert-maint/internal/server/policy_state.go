package server

// policy_state.go — what this agent process knows about the remote
// recovery-policy overlay (owner decision D3, milestone 2;
// docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §2.3). The overlay is
// applied only at start (config.ApplyPolicyOverlay); a write through PUT
// /v1/policy changes the file and this record, never the running
// configuration. GET /v1/status reports the difference as pending.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"culvert-maint/internal/config"
)

// policyWriteInterval is the rate limit of remote policy writes: one per
// 10 s (§3.1).
const policyWriteInterval = 10 * time.Second

// PolicyState is the server's record of the overlay. One mutex serialises
// every write (and the reads that render status), so two writes never race
// for the revision or the file.
type PolicyState struct {
	mu sync.Mutex
	// cfg is the configuration this process runs with (the overlay applied
	// at start). Never changed after New.
	cfg *config.Config
	// current is the overlay on disk as far as this process knows: the one
	// read at start (when it decoded) or the last one this process wrote.
	current *config.Overlay
	// invalid is the start's reason code while the on-disk overlay is the
	// invalid one found at start ("" otherwise).
	invalid string
	// invalidRevision is that overlay's revision when it decoded (merged
	// validation rejected it), 0 otherwise. It is both advertised and the
	// write fence, so a repair continues the sequence (revisions never repeat).
	invalidRevision uint64
	// lastWrite is when this process last wrote the overlay (rate limit).
	lastWrite time.Time
	// unsynced is set while current was renamed into place but the directory
	// fsync after the rename failed: the file is current, its durability is
	// not confirmed. A retry of that write re-attempts the fsync; any later
	// successful directory fsync covers it.
	unsynced bool
	// now, beforeRename and onDirSync are test seams. onDirSync sees every
	// directory fsync first; a non-nil return is injected as its failure.
	now          func() time.Time
	beforeRename func()
	onDirSync    func(dir string) error
}

// NewPolicyState records what cfg's start did with the overlay.
func NewPolicyState(cfg *config.Config) *PolicyState {
	ps := &PolicyState{cfg: cfg, now: time.Now}
	st := cfg.PolicyOverlay
	switch st.State {
	case config.OverlayStateApplied, config.OverlayStateLocked:
		ps.current = &config.Overlay{Schema: config.OverlaySchema, Revision: st.Revision, Keys: st.Keys.Clone(), WrittenAt: st.WrittenAt, RequestID: st.RequestID}
	case config.OverlayStateInvalid:
		ps.invalid, ps.invalidRevision = st.Reason, st.Revision
	}
	return ps
}

// revision is the overlay's current revision: the one this process knows,
// else the invalid start overlay's (0 when none, or when it did not decode).
// Status advertises exactly this value and writes are fenced on it. Caller
// holds mu.
func (p *PolicyState) revision() uint64 {
	if p.current == nil {
		return p.invalidRevision
	}
	return p.current.Revision
}

// Decorate adds the overlay block and each key's pending value to pol (the
// block RenderPolicy built from the running configuration).
func (p *PolicyState) Decorate(pol *PolicyStatus) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pol.Overlay = p.overlayStatus()
	for k, v := range p.pending() {
		if s := pol.setting(k); s != nil {
			s.Pending = v
		}
	}
}

// overlayStatus is the overlay block. Caller holds mu.
func (p *PolicyState) overlayStatus() *PolicyOverlayStatus {
	switch {
	case p.cfg.PolicyLock:
		return p.withHeader(&PolicyOverlayStatus{State: config.OverlayStateLocked})
	case p.invalid != "":
		return &PolicyOverlayStatus{State: config.OverlayStateInvalid, Reason: p.invalid, Revision: p.revision()}
	case p.current == nil:
		return &PolicyOverlayStatus{State: config.OverlayStateNone}
	case p.cfg.PolicyOverlay.State == config.OverlayStateApplied && p.current.Revision == p.cfg.PolicyOverlay.Revision:
		return p.withHeader(&PolicyOverlayStatus{State: config.OverlayStateApplied})
	}
	return p.withHeader(&PolicyOverlayStatus{State: config.OverlayStatePending})
}

func (p *PolicyState) withHeader(s *PolicyOverlayStatus) *PolicyOverlayStatus {
	if p.current != nil {
		s.Revision = p.current.Revision
		if !p.current.WrittenAt.IsZero() {
			at := p.current.WrittenAt
			s.WrittenAt = &at
		}
	}
	return s
}

// pending maps each key whose next-start value differs from the running one
// to that value, rendered like Effective. Caller holds mu. Nothing is pending
// under the lock, with no overlay, or while the invalid start overlay is
// still the one on disk.
func (p *PolicyState) pending() map[string]string {
	if p.cfg.PolicyLock || p.current == nil || p.invalid != "" {
		return nil
	}
	next, err := p.cfg.ResolvePolicy(p.current.Keys)
	if err != nil {
		return nil // every write was validated against the same base; not reachable
	}
	now, then := RenderPolicy(p.cfg), RenderPolicy(next)
	out := map[string]string{}
	for _, k := range config.PolicyKeys {
		if a, b := now.setting(k).Effective, then.setting(k).Effective; a != b {
			out[k] = b
		}
	}
	return out
}

// errOverlayUnsynced marks a writeOverlay failure after the rename: the file
// on disk is the new overlay, only the directory fsync failed.
var errOverlayUnsynced = errors.New("policy: overlay renamed, directory fsync failed")

// writeOverlay writes o to <state_dir>/policy/overlay.json: the agent's own
// encoding, a temp file in the same directory, fsync, mode 0600, rename,
// fsync of the directory. A crash leaves the old file or the new one, never
// a torn one. An error wrapping errOverlayUnsynced means the rename happened
// (o is the file now); any other error means the old file is untouched.
// Caller holds mu.
func (p *PolicyState) writeOverlay(o *config.Overlay) error {
	data, err := config.EncodeOverlay(o)
	if err != nil {
		return err
	}
	path := config.OverlayPath(p.cfg.StateDir)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("policy: mkdir: %w", err)
	}
	// The policy directory's own entry lives in state_dir: fsync it so a
	// first write's 200 survives a crash (as journal.New does for
	// reconcile/). Always, not only on creation: an earlier attempt may
	// have created the directory and failed before this point.
	if err := p.syncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return errors.New("policy: the overlay path is not a regular file")
	}
	tmp, err := os.CreateTemp(dir, ".overlay-*.tmp")
	if err != nil {
		return fmt.Errorf("policy: create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := writeSynced(tmp, data); err != nil {
		return err
	}
	if p.beforeRename != nil {
		p.beforeRename()
	}
	if err := os.Rename(tmpName, path); err != nil { // #nosec G703 -- both names are under the agent's own state_dir
		return fmt.Errorf("policy: rename: %w", err)
	}
	if err := p.syncDir(dir); err != nil {
		return fmt.Errorf("%w: %w", errOverlayUnsynced, err)
	}
	return nil
}

// resync re-attempts the directory fsync of an overlay renamed into place
// whose fsync failed, and clears unsynced when it succeeds. Caller holds mu.
func (p *PolicyState) resync() error {
	if !p.unsynced {
		return nil
	}
	if err := p.syncDir(filepath.Dir(config.OverlayPath(p.cfg.StateDir))); err != nil {
		return err
	}
	p.unsynced = false
	return nil
}

// syncDir fsyncs dir, reporting it to the test seam first.
func (p *PolicyState) syncDir(dir string) error {
	if p.onDirSync != nil {
		if err := p.onDirSync(dir); err != nil {
			return fmt.Errorf("policy: fsync dir: %w", err)
		}
	}
	return syncDir(dir)
}

func writeSynced(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("policy: write temp: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("policy: chmod temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("policy: fsync temp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("policy: close temp: %w", err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the agent-owned policy directory
	if err != nil {
		return fmt.Errorf("policy: open dir for fsync: %w", err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("policy: fsync dir: %w", err)
	}
	return nil
}
