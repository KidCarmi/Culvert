// D1.6c API handler: POST /v1/upgrades/apply (destructive upgrade apply).
//
// Flow (with inline auto-rollback, #375):
//
//	capture_before → CaptureRunningProxyImage (#357); best-effort — a
//	                 stack that is down is a valid state, not a failure.
//	                 Also derives the inline-rollback target (priorRef).
//	resolve_target → docker manifest inspect <image_ref> → target digest
//	                 set; compute already_current (running ∩ target).
//	pre_backup     → if requested AND not already_current: encrypted
//	                 backup; a failure ABORTS before any pull/restart.
//	pull           → docker pull <pinned repo@sha256> (P1.4; sudo-boundary
//	                 bound). The retag is deferred to restart.
//	restart        → docker tag … culvert/proxy:pinned + docker compose up -d
//	                 (retag adjacent to up, so a timeout between pull and
//	                 restart never advances the fixed tag).
//	                 If `up` fails and the container provably still runs
//	                 the prior image, the tag is moved back to it before
//	                 the stage returns (journal_phases.go).
//	health_gate    → internal/health probe; a post-restart failure marks
//	                 the op health_failed AND triggers inline rollback.
//	verify         → re-capture the running image; the pinned digest is
//	                 HARD-verified. A failure also triggers inline rollback.
//	recovery:rollback_* → when the upgrade failed POST-RESTART and a valid
//	                 prior target exists and rollback_on_failure is set, the
//	                 SHARED image-rollback core (pull→restart→health→verify)
//	                 re-pins the prior digest, inside this op + lock. A
//	                 failed rollback promotes failure_reason to
//	                 rollback_failed (narrow override); a successful one
//	                 leaves health_failed (service restored). See
//	                 inline_rollback.go + rollback_stages.go.
//	report         → operator-facing summary line (always emitted).
//
// already_current is a runtime decision (it depends on what is actually
// running), so the pull/restart/health/verify stages each no-op when the
// running image already matches the target rather than being omitted at
// build time.
//
// Hygiene (#351/#357): only PARSED digests reach the op log — never the
// raw inspect JSON. The pin survives sudo via the env_keep Defaults in
// packaging/sudoers/culvert-maint (plan § 2.3.1).
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"culvert-maint/internal/auth"
	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
	"culvert-maint/internal/runner"
)

// upgradeApplyRequest is the POST /v1/upgrades/apply body.
type upgradeApplyRequest struct {
	ImageRef      string `json:"image_ref"`
	PreBackup     bool   `json:"pre_backup"`
	PassphraseRef string `json:"passphrase_ref,omitempty"`
	// RollbackOnFailure enables inline auto-rollback when the upgrade
	// fails its post-restart health/verify gate. A pointer so omitted
	// (nil) DEFAULTS TO TRUE (opt-out); pass false to disable (#375 §1).
	RollbackOnFailure *bool  `json:"rollback_on_failure,omitempty"`
	IdempotencyKey    string `json:"idempotency_key,omitempty"`
}

func (s *Server) handleUpgradeApply(w http.ResponseWriter, r *http.Request, peer auth.PeerInfo) {
	if s.opts.Runner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "runner_not_wired"})
		return
	}
	if s.opts.HealthProbeFactory == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "health_probe_not_wired"})
		return
	}
	var req upgradeApplyRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "decode: " + err.Error()})
		return
	}
	// Argv-safety shape, then the operator's image_allowlist policy gate.
	// Both pass before any runner method — and therefore any sudo — runs.
	if err := runner.ValidateImageRef(req.ImageRef); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.opts.Cfg.ImageAllowlist == nil || !s.opts.Cfg.ImageAllowlist.MatchString(req.ImageRef) {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("image_ref %q is not permitted by image_allowlist", req.ImageRef),
		})
		return
	}
	// pre_backup uses the encrypted backup path, so it requires a
	// passphrase_ref; without pre_backup a passphrase_ref is meaningless.
	if req.PreBackup {
		if req.PassphraseRef == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pre_backup=true requires passphrase_ref"})
			return
		}
		if err := validatePassphraseRefShape(req.PassphraseRef, s.opts.Runner.EnvAllowSnapshot()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	} else if req.PassphraseRef != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pre_backup=false must not include passphrase_ref"})
		return
	}

	// Inline auto-rollback is opt-out: nil (omitted) → true (#375 §1).
	rollbackOnFailure := req.RollbackOnFailure == nil || *req.RollbackOnFailure

	// Self-heal preflight (record-only, never blocks): if no compose override is
	// configured, the `restart` stage recreates the proxy with a single `-f` and
	// will DROP any override-supplied socket wiring — after which the CP can no
	// longer reach this agent. We RECORD it in op params (also on /v1/status) for
	// a CP/GUI consumer rather than refuse, because a host may legitimately run
	// without the socket (e.g. wiring baked into its base compose, or a local-only
	// operator). The agent cannot introspect the proxy's mounts (that would need a
	// new, format-unlocked `docker inspect` sudoers line), so this config-derived
	// flag is the signal.
	composeOverrideConfigured := s.opts.Cfg.ComposeOverrideFile != ""

	params := map[string]interface{}{
		"image_ref":                   req.ImageRef,
		"pre_backup":                  req.PreBackup,
		"passphrase_ref":              req.PassphraseRef,
		"rollback_on_failure":         rollbackOnFailure,
		"compose_override_configured": composeOverrideConfigured,
	}

	imageRef := req.ImageRef
	preBackup := req.PreBackup
	passRef := req.PassphraseRef

	// acc/racc are shared between the stage closures and the result
	// computer; acc.actor/opID feed the upgrades.apply:rollback audit.
	acc := &upgradeApplyAccumulator{actor: peer.String()}
	racc := &rollbackAccumulator{evidence: &acc.evidence}

	op, deduped, herr := s.startAsyncOp(r, peer, ops.KindUpgradeApply, req.IdempotencyKey, params,
		func() ([]ops.FlowStage, *opError) {
			var resolved string
			if preBackup {
				rp, rerr := readPassphraseFromEnv(passRef)
				if rerr != nil {
					return nil, &opError{Status: http.StatusBadRequest, Body: map[string]string{"error": rerr.Error()}}
				}
				resolved = rp
			}
			return s.buildUpgradeApplyStages(acc, racc, imageRef, preBackup, resolved, rollbackOnFailure), nil
		},
		withOpIDHook(func(id string) { acc.opID = id }),
		withResultFn(func(state ops.State, _ ops.FailureReason) map[string]interface{} {
			return s.upgradeApplyResult(acc, state)
		}),
		// An already-current apply succeeds without re-pinning the tag or
		// probing health, so it establishes nothing.
		withRetiresInterrupted(func() bool { return !acc.alreadyCurrent }),
		withEndStateSafe(applyEndStateSafe(acc)),
	)
	if herr != nil {
		writeJSON(w, herr.Status, herr.Body)
		return
	}
	writeOpResponse(w, op, deduped)
}

// stageRun is the FlowStage.Run signature, aliased for the apply helpers.
type stageRun = func(context.Context) ([]byte, []byte, error)

// upgradeApplyAccumulator carries parsed digests + decisions across the
// apply stages. It holds ONLY parsed identifiers — never raw inspect JSON.
type upgradeApplyAccumulator struct {
	targetDigests       []string // bare sha256, from manifest inspect
	pinnedRef           string   // repo@sha256:<digest> actually pulled/restarted
	pinnedDigest        string   // bare sha256 of pinnedRef
	priorImageID        string   // running image config digest (before)
	priorDigests        []string // bare sha256 of the running RepoDigests (before)
	alreadyCurrent      bool
	runningAfterID      string
	runningAfterDigests []string
	healthSummary       string
	// evidence is the latest capture of the running proxy image and whether a `compose up`
	// ran after it; the final running image is reported from it (running_evidence.go).
	evidence runningEvidence

	// Inline auto-rollback state (#375). Set/read across stages + the
	// result computer; acc.opID/actor feed the rollback audit sub-action.
	opID                     string
	actor                    string
	priorRef                 string // full repo@sha256:<digest> rollback target (before)
	priorCaptureReason       string // "" if priorRef valid, else no_prior_digest / ambiguous_prior_digest
	upgradeFailedPostRestart bool   // set by restart(on error)/health_gate/verify — the running image is now new/indeterminate, so rollback may fire
	restartLeftPrior         bool   // restart's `up` failed and a post-failure capture proved the container still runs the prior image (never recreated)
	barrierWritten           bool   // the PhaseRestarting write-ahead barrier is durable: from here the fixed tag may move (terminal_record.go)
	rollbackAttempted        bool
	rollbackRestarted        bool // rollback_restart succeeded (new image is the prior one)
	rollbackSucceeded        bool
	rollbackFailed           bool   // a rollback stage errored
	rollbackSkipReason       string // post-restart skip: disabled / no_prior_digest / ambiguous_prior_digest

	// recordKind / recordMode name the journal record this accumulator advances,
	// for the two writes that may have to re-create a vanished record (the
	// write-ahead barrier and the rollback arm). Empty: an upgrade. A standalone
	// image rollback journals through the same accumulator (ADR-0062 gap 6,
	// standalone_rollback_journal.go).
	recordKind string
	recordMode string
}

// recordKindMode is the kind and mode of the record acc advances.
func (acc *upgradeApplyAccumulator) recordKindMode() (kind, mode string) {
	if acc.recordKind == "" {
		return ops.KindUpgradeApply, ""
	}
	return acc.recordKind, acc.recordMode
}

// buildUpgradeApplyStages constructs the destructive apply flow.
// requestedRef is the operator's original image_ref (tag or digest); the
// flow resolves it to a concrete repo@sha256:<digest> pin (acc.pinnedRef)
// and pulls/restarts/verifies against THAT, never the raw tag.
//
//nolint:funlen // single-pass orchestration; splitting hides the capture→resolve→backup→pull→restart→health→verify ordering
func (s *Server) buildUpgradeApplyStages(acc *upgradeApplyAccumulator, racc *rollbackAccumulator, requestedRef string, preBackup bool, resolvedPassphrase string, rollbackOnFailure bool) []ops.FlowStage {
	preBackupFilename := "pre-upgrade-" + time.Now().UTC().Format("20060102T150405Z") + ".tar.gz.enc"

	stages := []ops.FlowStage{
		{
			// Capture what is ACTUALLY running before we touch anything.
			// A capture failure (stack down / fresh deploy) is a valid
			// state, not an op failure — we proceed without a prior. Also
			// derive the inline-rollback target (priorRef) here.
			Name:          "capture_before",
			FailureReason: ops.ReasonCommandError,
			Run: func(ctx context.Context) ([]byte, []byte, error) {
				// Look only at a Docker nothing outstanding can still change
				// (settle.go). Everything this operation concludes from the
				// capture — the rollback target, and "already current", which
				// skips the restart and the health gate altogether — would
				// otherwise be read off a container that may be on its way out.
				if _, serr := s.settleInterrupted(ctx); serr != nil {
					return nil, nil, serr
				}
				ri, err := s.opts.Runner.CaptureRunningProxyImage(ctx)
				if err != nil {
					acc.priorCaptureReason = "no_prior_digest"
					// Capture step done (no prior to record); advance the journal.
					s.advanceJournalPhaseBestEffort(acc, journal.PhaseCaptured)
					return []byte("capture_before: no running proxy captured (" + errString(err) + ")"), nil, nil
				}
				acc.evidence.noteCapture(ri)
				acc.priorImageID = ri.RunningImageID
				acc.priorDigests = bareDigests(ri.RepoDigests)
				s.deriveRollbackTarget(acc, ri.RepoDigests)
				// Prior (rollback target) now known — fold it into the journal record.
				s.advanceJournalPhaseBestEffort(acc, journal.PhaseCaptured)
				return []byte(fmt.Sprintf("capture_before: running_image_id=%s prior_digests=%s prior_ref=%q rollback_target=%s",
					ri.RunningImageID, joinDigests(acc.priorDigests), acc.priorRef, rollbackTargetNote(acc))), nil, nil
			},
		},
		{
			// Remote registry lookup → target digest set, then PIN a
			// concrete repo@sha256:<digest>. A digest request is used
			// as-is; a tag is resolved to a digest. A failure here fails
			// the op: we cannot determine (or pin) what to upgrade to.
			Name:          "resolve_target",
			FailureReason: ops.ReasonCommandError,
			Run: func(ctx context.Context) ([]byte, []byte, error) {
				res, rerr := s.opts.Runner.ComposeManifestInspect(ctx, requestedRef)
				if res == nil {
					return nil, nil, rerr
				}
				acc.targetDigests = extractDigests(res.Stdout)
				if rerr != nil {
					return []byte("resolve_target: remote inspect failed"), res.Stderr, rerr
				}
				if d := digestRE.FindString(requestedRef); d != "" {
					// Already a digest ref — pin it verbatim.
					acc.pinnedRef = requestedRef
					acc.pinnedDigest = d
				} else {
					// Tag ref — resolve to a single, host-correct manifest
					// descriptor digest STRUCTURALLY. We must NOT pick
					// targetDigests[0]: extractDigests scrapes every sha256
					// token from the verbose JSON (including layer/config
					// blob digests inside the embedded manifest bodies), and
					// a multi-arch image offers one descriptor per platform.
					// resolveTargetManifestDigest reads Descriptor.digest and
					// disambiguates by host platform, failing closed on any
					// ambiguity rather than pinning an arbitrary digest.
					pd, derr := resolveTargetManifestDigest(res.Stdout)
					if derr != nil {
						return []byte("resolve_target: " + derr.Error() + " for tag " + requestedRef), res.Stderr,
							fmt.Errorf("resolve_target: %w", derr)
					}
					acc.pinnedDigest = pd
					acc.pinnedRef = imageRepo(requestedRef) + "@" + acc.pinnedDigest
				}
				if digestSetsIntersect(acc.priorDigests, acc.targetDigests) {
					acc.alreadyCurrent = true
				}
				// Target pinned — fold TargetRef/TargetDigest into the journal record.
				s.advanceJournalPhaseBestEffort(acc, journal.PhaseResolved)
				return []byte(fmt.Sprintf("resolve_target: requested_ref=%q pinned_ref=%q target_digests=%s already_current=%v",
					requestedRef, acc.pinnedRef, joinDigests(acc.targetDigests), acc.alreadyCurrent)), res.Stderr, nil
			},
		},
		{
			// Encrypted pre-upgrade backup. Skipped when already current
			// or not requested. A failure ABORTS — nothing is pulled.
			Name:          "pre_backup",
			FailureReason: ops.ReasonCLIError,
			Run: func(ctx context.Context) ([]byte, []byte, error) {
				if acc.alreadyCurrent {
					return []byte("pre_backup: skipped (already current)"), nil, nil
				}
				if !preBackup {
					return []byte("pre_backup: skipped (pre_backup=false)"), nil, nil
				}
				res, rerr := s.opts.Runner.ComposeBackupEncrypted(ctx, preBackupFilename, resolvedPassphrase)
				if res == nil {
					return nil, nil, rerr
				}
				return res.Stdout, res.Stderr, rerr
			},
		},
		{
			// P1.4: pull the repo-bound pinned digest (sudo-boundary
			// pattern-matched argv, not an env var). The retag to the fixed
			// culvert/proxy:pinned tag is deliberately deferred to `restart`
			// so a timeout BETWEEN pull and restart never advances the tag.
			Name:          "pull",
			FailureReason: ops.ReasonCommandError,
			Run: skipIfCurrent(acc, "pull", func(ctx context.Context) ([]byte, []byte, error) {
				res, rerr := s.opts.Runner.ComposePullDigest(ctx, acc.pinnedRef)
				if res == nil {
					return nil, nil, rerr
				}
				if rerr == nil {
					// New image is local; the fixed tag has NOT advanced — this is
					// the last SAFE boundary (a crash here needs no reconciliation).
					s.advanceJournalPhaseBestEffort(acc, journal.PhasePulled)
				}
				return res.Stdout, res.Stderr, rerr
			}),
		},
		{
			// P1.4: retag the pulled digest to culvert/proxy:pinned and
			// recreate the stack IN THE SAME STAGE. Keeping the retag
			// adjacent to `up` means the fixed tag is advanced only when the
			// restart it belongs to is actually running — a timeout between
			// pull and restart cannot strand the tag ahead of the daemon. A
			// `docker compose up -d` failure is INDETERMINATE (the container
			// may have been recreated on the new image before failing), so
			// it is treated as post-restart and inline rollback fires.
			Name:          "restart",
			FailureReason: ops.ReasonCommandError,
			Run:           skipIfCurrent(acc, "restart", s.restartWithBarrier(acc)),
		},
		{
			// Health gate. On a post-restart failure the op is marked
			// health_failed AND inline rollback is triggered.
			Name:          "health_gate",
			FailureReason: ops.ReasonHealthFailed,
			Run:           skipIfCurrent(acc, "health_gate", s.targetHealthGate(acc)),
		},
		{
			// Post-restart verification (the #351 output-side guarantee):
			// the running image's RepoDigest must include the pinned
			// digest. The pin is always a concrete digest, so this is a
			// hard check for both tag and digest requests.
			Name:          "verify",
			FailureReason: ops.ReasonHealthFailed,
			Run:           skipIfCurrent(acc, "verify", s.verifyRunningImage(acc)),
		},
	}

	// Inline auto-rollback: the SHARED image-rollback core, decorated as
	// recovery stages (see inlineRollbackStages).
	stages = append(stages, s.inlineRollbackStages(acc, racc, rollbackOnFailure)...)

	// Always emit the operator-facing summary, even after a failure, so
	// the op log records both the upgrade and rollback outcome.
	stages = append(stages, ops.FlowStage{
		Name:            "report",
		ContinueOnError: true,
		FailureReason:   ops.ReasonCommandError,
		Run: func(ctx context.Context) ([]byte, []byte, error) {
			note := s.captureFinalEvidence(ctx, acc)
			fr := s.finalRunningFrom(&acc.evidence)
			summary := fmt.Sprintf(
				"upgrade_apply requested_ref=%q pinned_ref=%q already_current=%v pre_backup=%v target_digests=%s prior_digests=%s running_after=%s health=[%s] | rollback attempted=%v succeeded=%v target=%s final_running=%s final_running_state=%s final_running_image_id=%s%s",
				requestedRef, acc.pinnedRef, acc.alreadyCurrent, preBackup,
				joinDigests(acc.targetDigests), joinDigests(acc.priorDigests),
				joinDigests(acc.runningAfterDigests), acc.healthSummary,
				acc.rollbackAttempted, acc.rollbackSucceeded, acc.rollbackTargetDigest(),
				orDash(fr.digest), fr.state, orDash(fr.imageID), note,
			)
			return []byte(summary), nil, nil
		},
	})
	return stages
}

// skipIfCurrent wraps a stage Run so it no-ops (success) when the running
// image already matches the target. already_current is a runtime decision,
// so pull/restart/health/verify are skipped here rather than omitted at
// build time.
func skipIfCurrent(acc *upgradeApplyAccumulator, label string, run stageRun) stageRun {
	return func(ctx context.Context) ([]byte, []byte, error) {
		if acc.alreadyCurrent {
			return []byte(label + ": skipped (already current)"), nil, nil
		}
		return run(ctx)
	}
}

// targetHealthGate is the apply `health_gate` stage body: the production probe
// of the target the restart just started, inside a gate:target checkpoint
// (ADR-0062 slice 3b). The checkpoint is written FAIL-CLOSED before the probe:
// if it cannot be, the gate counts as failed (checkpoint_unwritable) and the
// inline rollback runs, which can only lead to the conservative branch. A
// failure's result is written before this stage returns, so before any
// rollback stage moves anything, and never blocks it.
func (s *Server) targetHealthGate(acc *upgradeApplyAccumulator) stageRun {
	return func(ctx context.Context) ([]byte, []byte, error) {
		if err := s.beginTargetGate(acc); err != nil {
			acc.upgradeFailedPostRestart = true
			return []byte("health_gate: the gate could not be recorded as begun; treating it as failed (the target may be healthy)"), nil,
				&ops.ReasonError{Reason: ops.ReasonCheckpointUnwritable, Err: fmt.Errorf("health gate checkpoint write failed: %w", err)}
		}
		hr, herr := s.opts.HealthProbeFactory().Run(ctx)
		if herr != nil {
			acc.upgradeFailedPostRestart = true
			s.endGateBestEffort(acc.opID, journal.StepGateTarget, gateFailed("probe_error"))
			return nil, nil, herr
		}
		acc.healthSummary = fmt.Sprintf("ready=%v ready_detail=%q health=%v health_detail=%q duration=%s",
			hr.ReadyOK, hr.ReadyDetail, hr.HealthOK, hr.HealthDetail, hr.TotalDuration)
		if hr.Failed() {
			// Post-restart failure: the new image is running but
			// unhealthy → this is what triggers inline rollback.
			acc.upgradeFailedPostRestart = true
			s.endGateBestEffort(acc.opID, journal.StepGateTarget, gateFailed("unhealthy"))
			return []byte(acc.healthSummary), nil, errors.New(hr.ReadyDetail)
		}
		// The gate is not over: verify is its second half. Its result is
		// written there.
		return []byte(acc.healthSummary), nil, nil
	}
}

// verifyRunningImage re-captures the running proxy image after the restart
// and HARD-verifies that its RepoDigest includes the pinned digest. The
// pin is always concrete (resolve_target turns a tag into a digest), so
// this is a hard check for both tag and digest requests.
func (s *Server) verifyRunningImage(acc *upgradeApplyAccumulator) stageRun {
	return func(ctx context.Context) ([]byte, []byte, error) {
		ri, err := s.opts.Runner.CaptureRunningProxyImage(ctx)
		if err != nil {
			acc.upgradeFailedPostRestart = true
			s.endGateBestEffort(acc.opID, journal.StepGateTarget, gateFailed("verify_capture"))
			return []byte("verify: post-restart capture failed"), nil,
				fmt.Errorf("post-restart capture failed: %w", err)
		}
		acc.evidence.noteCapture(ri) // valid evidence even when it contradicts the pin
		acc.runningAfterDigests = bareDigests(ri.RepoDigests)
		if acc.pinnedDigest != "" && !containsString(acc.runningAfterDigests, acc.pinnedDigest) {
			acc.upgradeFailedPostRestart = true
			s.endGateBestEffort(acc.opID, journal.StepGateTarget, gateFailed("digest_mismatch"))
			return []byte(fmt.Sprintf("verify: running digests=%s do NOT include pinned %s",
					joinDigests(acc.runningAfterDigests), acc.pinnedDigest)), nil,
				fmt.Errorf("post-restart running image does not match pinned digest %s", acc.pinnedDigest)
		}
		// Only a digest-verified capture names the target (F1): a later journal
		// write must never fold in the id of an image that failed this check.
		acc.runningAfterID = ri.RunningImageID
		// Health + verify passed; success is imminent (the op still has the
		// report stage, and terminal removal will retire the record).
		s.endGateBestEffort(acc.opID, journal.StepGateTarget, journal.CheckpointPassed)
		s.advanceJournalPhaseBestEffort(acc, journal.PhaseVerified)
		s.noteInstalledBestEffort(acc)
		return []byte(fmt.Sprintf("verify: running_image_id=%s running_digests=%s",
			ri.RunningImageID, joinDigests(acc.runningAfterDigests))), nil, nil
	}
}

// imageRepo returns the repository portion of an image reference,
// dropping any `@digest` or `:tag`. The tag is the `:` that follows the
// last `/` (so a registry host:port is preserved). For
// `ghcr.io/kidcarmi/culvert:v1` → `ghcr.io/kidcarmi/culvert`.
func imageRepo(ref string) string {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		return ref[:i]
	}
	slash := strings.LastIndexByte(ref, '/')
	if colon := strings.LastIndexByte(ref, ':'); colon > slash {
		return ref[:colon]
	}
	return ref
}

// bareDigests extracts the bare sha256 token from each full
// `repo@sha256:…` reference, dropping anything malformed.
func bareDigests(repoRefs []string) []string {
	out := make([]string, 0, len(repoRefs))
	for _, ref := range repoRefs {
		if d := digestRE.FindString(ref); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// digestSetsIntersect reports whether two bare-digest sets share a member.
func digestSetsIntersect(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(a))
	for _, d := range a {
		set[d] = struct{}{}
	}
	for _, d := range b {
		if _, ok := set[d]; ok {
			return true
		}
	}
	return false
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
