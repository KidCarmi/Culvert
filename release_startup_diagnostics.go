package main

import "sync/atomic"

// Release Management startup refusal, made visible on the operator contract.
//
// loadReleaseManagement is best-effort and non-fatal: a malformed trust key, a
// broken Sigstore override, an empty enforce-mode trust ring or a rejected
// proxy-repo binding leaves Release Management unpublished (or published as a
// warning-only manager) and the Release Management panel reports a bare
// "release management not configured" 503 — the wording an operator who DID
// configure it least expects. The cause was written only to the startup log,
// and checkReleaseVerifyPosture deliberately contributes nothing when no
// manager is composed, so Diagnostics looked healthy. This record is
// report-only: it never changes whether Release Management loads, the trust
// ring, the verify mode, or any dispatch decision.

const releaseManagementDisabledCode = "release_management_disabled"

// releaseStartupRefusal is the cause class of the latest loadReleaseManagement
// refusal; nil while the latest composition succeeded (or none has run).
var releaseStartupRefusal atomic.Pointer[releaseRefusal]

type releaseRefusal struct {
	// cause is a fixed, viewer-safe sentence naming what was refused. The raw
	// error (which may echo trust-key IDs or file paths) stays in the server log.
	cause string
	// deliberate marks the supported deactivation path (keyless trust turned
	// off by an empty trusted-root override with no ed25519 roots): reported as
	// an ok row that explains the state rather than a warning.
	deliberate bool
}

const (
	releaseRefusalTrustKeys = "the release catalog trust keys (" + envReleaseCatalogTrustKeys +
		" or the baked roots) could not be parsed"
	releaseRefusalSigstore = "the Sigstore trust configuration (" + envReleaseSigstoreIdentity +
		" or " + envReleaseSigstoreTrustedRoot + ") could not be loaded"
	releaseRefusalTrustRing = "a release catalog trust key was rejected (unsupported algorithm, wrong key length, " +
		"invalid or duplicate key_id in " + envReleaseCatalogTrustKeys + " or the baked roots)"
	releaseRefusalEmptyRing = "no release catalog trust root is configured, and an unsigned catalog is never trusted in enforce mode"
	releaseRefusalDispatch  = "the deployment binding (" + envReleaseProxyRepo + ") was rejected"
)

func recordReleaseStartupRefusal(cause string, deliberate bool) {
	releaseStartupRefusal.Store(&releaseRefusal{cause: cause, deliberate: deliberate})
}

func clearReleaseStartupRefusal() { releaseStartupRefusal.Store(nil) }

// trustStoreRefusal classifies a NewTrustStoreWithSigstore failure. The empty
// ring is the only failure that needs neither a key nor a verifier to be wrong;
// it is deliberate only when no Sigstore warning explains it.
func trustStoreRefusal(cfg releaseStartupConfig) (cause string, deliberate bool) {
	if len(cfg.trustKeys) == 0 && cfg.sigstore == nil && cfg.verifyMode == VerifyEnforce {
		return releaseRefusalEmptyRing, cfg.sigstoreWarn == ""
	}
	return releaseRefusalTrustRing, false
}

// checkReleaseManagementDisabled contributes one row while the latest startup
// composition refused Release Management and no serving manager has been
// published since; nothing otherwise.
func checkReleaseManagementDisabled() []OperatorContractCheck {
	ref := releaseStartupRefusal.Load()
	if ref == nil {
		return nil
	}
	if rm := currentReleaseManager(); rm != nil && rm.svc != nil {
		return nil
	}
	if ref.deliberate {
		return []OperatorContractCheck{{
			Code:   releaseManagementDisabledCode,
			Status: diagOK,
			Message: "Release Management is off on this node: " + ref.cause +
				" (the Sigstore trusted root was overridden with an empty file, the supported way to turn keyless trust off)",
			OperatorAction: "No action needed if this is intentional. To turn Release Management on, set " +
				envReleaseCatalogTrustKeys + " or remove the empty " + envReleaseSigstoreTrustedRoot +
				" override in the proxy environment and restart.",
		}}
	}
	return []OperatorContractCheck{{
		Code:   releaseManagementDisabledCode,
		Status: diagWarn,
		Message: "Release Management is DISABLED on this node because " + ref.cause +
			"; the Release Management panel reports it as not configured, and upgrades cannot be planned or dispatched from the GUI",
		OperatorAction: "Correct the named setting in the proxy environment and restart; the startup log line " +
			"\"release management disabled\" carries the exact error. For an urgent upgrade without a trust root, " +
			envReleaseCatalogVerify + "=permissive is the temporary break-glass.",
	}}
}
