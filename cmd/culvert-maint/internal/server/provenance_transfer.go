package server

// Provenance transfer on adoption (ADR-0063 owner decision D3, owner
// requirement 3).
//
// Runtime recovery (AGT-010) takes its provenance from installed.json or from
// a KEPT upgrade record whose target is the running image (keptUpgradeFor). An
// adoption that retires such a record (a fresh or revalidated resumed gate, or
// adopt at verified) used to take that provenance away with it: a later
// runtime failure of the adopted image was reported, not recovered. The
// transfer writes, before the record may be retired, exactly the provenance
// the record carried, to installed.json:
//
//   - only when the record itself satisfies the kept-record predicate (an
//     upgrade, target id = the image that runs, a prior other than it,
//     validated references): a record that was not provenance creates none,
//     so recovery authority is never expanded;
//   - with the same source op id, so AGT-010's per-(source, image) attempt
//     count carries on rather than restarting;
//   - committed (atomic write: temp file, fsync, rename, directory fsync) and
//     read back equal before the record is retired. Any failure keeps the
//     record (converged_not_retired, provenance_transfer_failed), so AGT-010
//     never loses its source. A crash anywhere leaves the record, the
//     committed file, or both, which name the same authority.
//
// It is the provenance a successful forward upgrade writes for the same change
// (noteInstalledBestEffort), which replaces installed.json the same way.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
	"culvert-maint/internal/runtimehealth"
)

// provenanceOf is the installed.json content that carries exactly the AGT-010
// provenance rec holds as a kept record, or ok=false when rec holds none.
func provenanceOf(rec *journal.Record, proxyRepo string, now time.Time) (runtimehealth.Installed, bool) {
	t, p := normID(rec.TargetImageID), normID(rec.PriorImageID)
	if rec.Kind != ops.KindUpgradeApply || rec.Mode != "" || rec.FromNewerAgent() || t == "" || p == "" || t == p ||
		rec.TargetRef == "" || normID(rec.TargetDigest) == "" {
		return runtimehealth.Installed{}, false
	}
	if ok, _ := validateReconcileRefs(rec, proxyRepo); !ok {
		return runtimehealth.Installed{}, false
	}
	return runtimehealth.Installed{
		OpID: rec.OpID, Kind: ops.KindUpgradeApply,
		ImageID: "sha256:" + t, Ref: rec.TargetRef, Digest: "sha256:" + normID(rec.TargetDigest),
		ReplacedImageID: "sha256:" + p, ReplacedRef: rec.PriorRef,
		InstalledAt: now,
	}, true
}

// errProvenanceMismatch: installed.json read back differs from what was written.
var errProvenanceMismatch = errors.New("installed.json read back differs from what was written")

// errProvenanceNotServing: a fresh read does not show container and fixed tag
// on the record's target, so it is not this image's provenance to transfer.
var errProvenanceNotServing = errors.New("the adopted target is not what runs now")

// transferProvenance runs before an adopting retirement's audit entry and
// removal. A nil error means: nothing to transfer (not an adoption, a record
// that is not provenance, or the runtime health store is off, as for a
// forward upgrade: AGT-009), or the transfer is committed and verified.
func (s *Server) transferProvenance(ctx context.Context, c *reconcileCase) error {
	st := s.opts.RuntimeHealth
	if !c.adopting || c.rec == nil || st == nil {
		return nil
	}
	want, ok := provenanceOf(c.rec, s.opts.Cfg.ProxyRepo, time.Now().UTC())
	if !ok {
		return nil
	}
	// Fresh facts, not this start's first read (an executed plan may have
	// changed what runs): container and fixed tag on the target, or nothing is
	// written and the record is kept (fail closed: retiring it without its
	// provenance is what requirement 3 forbids).
	fresh := c.in
	s.readReconcileFacts(ctx, c.rec, &fresh, false)
	t := normID(want.ImageID)
	if !fresh.DockerReadable || !fresh.ContainerRunning || normID(fresh.RunningImageID) != t || normID(fresh.TagImageID) != t {
		return errProvenanceNotServing
	}
	if err := st.WriteInstalled(want); err != nil {
		return fmt.Errorf("write installed.json: %w", err)
	}
	got, err := st.ReadInstalled()
	if err != nil {
		return fmt.Errorf("read installed.json back: %w", err)
	}
	if !sameProvenance(got, &want) {
		return errProvenanceMismatch
	}
	return nil
}

// sameProvenance: every field that carries authority is equal (InstalledAt
// is not authority).
func sameProvenance(got, want *runtimehealth.Installed) bool {
	return got != nil && got.OpID == want.OpID && got.Kind == want.Kind && got.ImageID == want.ImageID &&
		got.Ref == want.Ref && got.Digest == want.Digest &&
		got.ReplacedImageID == want.ReplacedImageID && got.ReplacedRef == want.ReplacedRef
}
