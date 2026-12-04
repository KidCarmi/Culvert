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
// /ready), and it adds nothing to the diagnostics verdict, because a ledger
// entry exists only after a recorded durable-write failure, which already
// holds storage_path at warn or fail. Base names only: the report is
// viewer-readable and must not disclose the data-directory layout.

import (
	"fmt"
	"strings"
	"time"
)

// maxConfigStoreDurabilityListed bounds the file names a row lists.
const maxConfigStoreDurabilityListed = 10

func checkConfigStoreDurability() []OperatorContractCheck {
	return configStoreDurabilityRows(storageLedgerSnapshot())
}

func configStoreDurabilityRows(st storageLedgerState) []OperatorContractCheck {
	if len(st.Failed) == 0 && len(st.Unsynced) == 0 {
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
	msg := strings.Join(parts, "; ") + fmt.Sprintf(" (since %s)", st.Since.UTC().Format(time.RFC3339))
	return []OperatorContractCheck{{
		Code:    "config_store_durability",
		Status:  diagWarn,
		Message: msg,
		OperatorAction: "Fix the data volume first (see the storage_path row of this report). Then save the affected settings " +
			"again: a successful save of a file clears it from this list. Until then, a restart loads the older content of a " +
			"file whose save failed, not what this node is enforcing now. Traffic and policy enforcement are not affected while the process runs.",
	}}
}

func listConfigStoreFiles(names []string) string {
	if len(names) <= maxConfigStoreDurabilityListed {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:maxConfigStoreDurabilityListed], ", ") +
		fmt.Sprintf(" and %d more", len(names)-maxConfigStoreDurabilityListed)
}
