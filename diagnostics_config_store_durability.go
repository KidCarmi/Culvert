package main

// diagnostics_config_store_durability.go — operator-contract row for the config
// durability ledger (storage_health.go, durability PR2).
//
// The storage_path row reports the PROCESS-WIDE durable-write state, which
// recovers on any later successful write. That is right for "is the disk
// failing now?" but hides a configuration store whose own save failed when an
// unrelated write (typically the config version the same request captured)
// succeeded right after it. This row names those store files until a later
// write to the SAME file lands.
//
// Report-only and WARN: it never changes the readiness verdict (it is not on
// /ready). A failed or unsynced entry adds nothing to the diagnostics verdict,
// because it exists only after a recorded durable-write failure, which already
// holds storage_path at warn or fail. A runtime-only entry (a rollback's
// CHAOS-46 surfaces) involves no failed write, so while it is listed this row
// can be what holds the diagnostics verdict at warn. Base names only: the report is
// viewer-readable and must not disclose the data-directory layout.

import (
	"fmt"
	"strings"
	"time"
)

// maxConfigStoreDurabilityListed bounds the file names a row lists.
const maxConfigStoreDurabilityListed = 10

func checkConfigStoreDurability() []OperatorContractCheck {
	st := storageLedgerSnapshot()
	st.Ahead = configStoreFilesAhead()
	return configStoreDurabilityRows(st)
}

func configStoreDurabilityRows(st storageLedgerState) []OperatorContractCheck {
	if len(st.Failed) == 0 && len(st.Unsynced) == 0 && len(st.RuntimeOnly) == 0 && len(st.LoadDiverged) == 0 && len(st.Ahead) == 0 {
		return nil
	}
	var parts []string
	if len(st.Failed) > 0 {
		parts = append(parts, fmt.Sprintf("%d configuration store file(s) do NOT hold the configuration this node is enforcing — their latest save failed: %s",
			len(st.Failed), listConfigStoreFiles(st.Failed)))
	}
	if len(st.Unsynced) > 0 {
		parts = append(parts, fmt.Sprintf("%d configuration store file(s) were written but the directory sync failed, so the change may not survive a crash: %s",
			len(st.Unsynced), listConfigStoreFiles(st.Unsynced)))
	}
	if len(st.RuntimeOnly) > 0 {
		parts = append(parts, fmt.Sprintf("%d configuration store file(s) are behind the running configuration because a rollback "+
			"restored settings it does not save (default action, IP filter, rate limit): %s",
			len(st.RuntimeOnly), listConfigStoreFiles(st.RuntimeOnly)))
	}
	if len(st.LoadDiverged) > 0 {
		parts = append(parts, fmt.Sprintf("%d configuration store file(s) could not be loaded at startup, so this node runs with "+
			"defaults or partial content for them while the file still holds the older content: %s",
			len(st.LoadDiverged), listConfigStoreFiles(st.LoadDiverged)))
	}
	if len(st.Ahead) > 0 {
		parts = append(parts, fmt.Sprintf("%d configuration store file(s) were changed in memory and that change has not been written yet, "+
			"so a commit made now is recorded not durable: %s", len(st.Ahead), listConfigStoreFiles(st.Ahead)))
	}
	msg := strings.Join(parts, "; ")
	if !st.Since.IsZero() {
		msg += fmt.Sprintf(" (since %s)", st.Since.UTC().Format(time.RFC3339))
	}
	return []OperatorContractCheck{{
		Code:           "config_store_durability",
		Status:         diagWarn,
		Message:        msg,
		OperatorAction: configStoreDurabilityAction(st),
	}}
}

// configStoreDurabilityAction names the remedy for each kind of entry present:
// a failed write needs the volume fixed, a rollback's runtime-only file needs
// a save, and a file that could not be loaded needs an operator choice.
func configStoreDurabilityAction(st storageLedgerState) string {
	var steps []string
	if len(st.Failed) > 0 || len(st.Unsynced) > 0 {
		steps = append(steps, "Fix the data volume first (see the storage_path row of this report). Then save the affected settings "+
			"again: a successful save of a file clears it from this list. Until then, a restart loads the older content of a "+
			"file whose save failed, not what this node is enforcing now.")
	}
	if len(st.LoadDiverged) > 0 {
		steps = append(steps, "A file that could not be loaded at startup still holds its older content; the startup log names the cause. "+
			"To keep that content, fix the file's permissions or content and restart. Saving that setting instead replaces the file "+
			"with what this node enforces now, and the older content is lost.")
	}
	if len(st.RuntimeOnly) > 0 {
		steps = append(steps, "Save any admin setting (for example, the default action) to write the running configuration to "+
			"admin_settings.json: a successful save clears it from this list. Until then, a restart restores the values those "+
			"settings had before the rollback.")
	}
	if len(st.Ahead) > 0 {
		steps = append(steps, "A file changed in memory and not yet written is usually a save still in progress and clears when it "+
			"lands. If it stays listed, its save failed or never ran: save that setting again.")
	}
	return strings.Join(steps, " ") + " Traffic and policy enforcement are not affected while the process runs."
}

func listConfigStoreFiles(names []string) string {
	if len(names) <= maxConfigStoreDurabilityListed {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:maxConfigStoreDurabilityListed], ", ") +
		fmt.Sprintf(" and %d more", len(names)-maxConfigStoreDurabilityListed)
}
