package main

import (
	"fmt"
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/dataepoch"
)

// dataEpochFinding is what checkDataEpochAtBoot found that the operator must
// know about: the marker could not be read, or a newer build wrote the data.
type dataEpochFinding struct {
	unreadable bool
	newerEpoch int
}

// dataEpochBootFinding records that startup finding. Boot-time fact, cleared
// only by the next start, so the diagnostics row reads an atomic and does no
// disk I/O at request time. nil means the marker read and was not newer.
var dataEpochBootFinding atomic.Pointer[dataEpochFinding]

// checkDataEpochPosture surfaces the boot finding of checkDataEpochAtBoot in
// the operator contract. Both cases were a single startup log line, yet both
// matter to an operator: an unreadable marker makes the maintenance agent's
// runtime recovery treat the data as of unknown compatibility, so it will not
// put an earlier image back on it; newer data means this build is running on
// data it was not built to read. Report-only: it changes neither the marker
// nor the boot, and the message names no file path or error text (the startup
// log has them).
func checkDataEpochPosture() []OperatorContractCheck {
	f := dataEpochBootFinding.Load()
	switch {
	case f == nil:
		return nil
	case f.unreadable:
		return []OperatorContractCheck{{
			Code:   "data_epoch_unreadable",
			Status: diagWarn,
			Message: "the data epoch marker (" + dataepoch.MarkerName + " in the data directory) could not be read at startup — " +
				"the data's compatibility with earlier images is unknown, so the maintenance agent's runtime recovery will not restore an earlier image onto it",
			OperatorAction: "Do not roll this node back to an earlier image until the marker is repaired. Download a support bundle (the startup log names the read error) and repair or restore the marker with support; the row clears at the next start once the marker reads.",
		}}
	default:
		return []OperatorContractCheck{{
			Code:   "data_epoch_newer",
			Status: diagWarn,
			Message: fmt.Sprintf("this data directory was written by a newer build (data epoch %d) than this build reads (epochs %d to %d) — "+
				"the node is running a downgraded image on data it was not built to read", f.newerEpoch, dataepoch.OldestReadable, dataepoch.Current),
			OperatorAction: "Return this node to a release whose data range includes this epoch; running this build on the data is unsupported. The row clears at the next start on a build that reads the data.",
		}}
	}
}
