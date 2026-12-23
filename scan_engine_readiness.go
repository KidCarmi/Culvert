package main

// scan_engine_readiness.go — one honest answer to "is any body scan engine
// actually working on this node" (compliance finding F-019).
//
// Before this file the question had no owner. /ready adds a `yara` row only
// while rules are loaded and says nothing when there are none; the
// yara_engine_posture diagnostics row reads "fail-closed on timeout and
// saturation" with zero rules loaded; and the legacy dashboard's Engines tile
// turned green whenever the block COUNTERS could be fetched. A node with an
// empty rules directory and no antivirus daemon therefore looked protected on
// every surface an operator checks.
//
// Report-only. The facts are read when the status endpoint or the diagnostics
// report is requested, never on the request path, and nothing here changes
// scanning, blocking, fail-open/fail-closed behaviour, readiness or defaults.
// Running without any engine stays a supported posture: it is a warning, not a
// failure.

import (
	"sort"
	"strings"
)

// Per-engine state vocabulary of the `engines_ready` status key. Fixed and
// low-cardinality: the dashboard tile and automation switch on these strings.
const (
	engineStateReady       = "ready"       // configured and able to give a verdict
	engineStateOff         = "off"         // not configured on this node
	engineStateDisabled    = "disabled"    // configured, switched off by an administrator
	engineStateNoRules     = "no_rules"    // YARA rules directory configured, zero rules loaded
	engineStateUnreachable = "unreachable" // configured, not answering
	engineStateStarting    = "starting"    // configured, first status check not answered yet
	engineStateUnknown     = "unknown"     // an older scan service that does not report it
)

// Engine names used as keys of engines_ready.engines.
const (
	engineClamAV = "clamav"
	engineYARA   = "yara"
	engineDPI    = "dpi"
	engineRemote = "remote_scanner"
)

// engineReadyOK / engineReadyWarn are the two values of engines_ready.state.
const (
	engineReadyOK   = "ok"
	engineReadyWarn = "warn"
)

// scanEnginesCode is the diagnostics code of the engine-readiness row.
const scanEnginesCode = "scan_engines"

// engineDisplayOrder fixes the order engines are named in, so the summary text
// is stable across calls (map iteration is not).
var engineDisplayOrder = []string{engineRemote, engineClamAV, engineYARA, engineDPI}

// engineDisplayName is the plain-language name of each engine.
var engineDisplayName = map[string]string{
	engineRemote: "the remote scan service",
	engineClamAV: "ClamAV antivirus",
	engineYARA:   "YARA rules",
	engineDPI:    "content patterns",
}

// engineProblemText says, per engine and degraded state, what is wrong and
// what it means for traffic. The remote sentence names both outcomes: a failed
// status check alone does not tell a refused connection (fail-open) from a
// hung service (scans run out of time and are blocked). States absent from this table are not problems on
// their own (off, disabled, unknown, ready).
var engineProblemText = map[string]map[string]string{
	engineRemote: {
		engineStateUnreachable: "The remote scan service is not answering. Content is forwarded without scanning if it refuses connections, or blocked if it accepts them and does not reply in time; the Diagnostics page shows which is happening.",
		engineStateStarting:    "The remote scan service has not answered its first check yet.",
	},
	engineClamAV: {
		engineStateUnreachable: "ClamAV antivirus is not answering, so content is forwarded without an antivirus check.",
		engineStateStarting:    "ClamAV antivirus has not answered its first check yet.",
	},
	engineYARA: {
		engineStateNoRules: "YARA has a rules directory but no rules are loaded, so YARA checks nothing.",
	},
}

// engineReadiness is the computed readiness of the body scan engines.
type engineReadiness struct {
	State   string            // engineReadyOK or engineReadyWarn
	Summary string            // one or more plain sentences
	Engines map[string]string // engine name -> state
}

// statusValue renders the readiness as the JSON value of `engines_ready`.
func (e engineReadiness) statusValue() map[string]interface{} {
	engines := make(map[string]interface{}, len(e.Engines))
	for k, v := range e.Engines {
		engines[k] = v
	}
	return map[string]interface{}{
		"state":   e.State,
		"summary": e.Summary,
		"engines": engines,
	}
}

// summarizeEngines rolls per-engine states up into a state and a summary.
//
// Warn when any engine is in a degraded state, or when no engine is ready at
// all. An engine that is off or switched off is not degraded by itself: a node
// may run ClamAV without YARA. It only matters when nothing else is ready.
func summarizeEngines(engines map[string]string) engineReadiness {
	var ready, problems []string
	for _, name := range engineDisplayOrder {
		st, ok := engines[name]
		if !ok {
			continue
		}
		if st == engineStateReady {
			ready = append(ready, engineDisplayName[name])
		}
		if msg := engineProblemText[name][st]; msg != "" {
			problems = append(problems, msg)
		}
	}
	out := engineReadiness{State: engineReadyOK, Engines: engines}
	switch {
	case len(problems) > 0:
		out.State = engineReadyWarn
		out.Summary = strings.Join(problems, " ")
		if len(ready) > 0 {
			out.Summary += " Still working: " + strings.Join(ready, ", ") + "."
		}
	case len(ready) == 0:
		out.State = engineReadyWarn
		out.Summary = "No body scan engine is active. Downloads and uploads are not checked for malware or content patterns. Threat feeds and policy rules still apply."
	default:
		out.Summary = "Body scanning is active: " + strings.Join(ready, ", ") + "."
	}
	return out
}

// clamAVEngineState maps the ClamAVStatus vocabulary onto an engine state.
func clamAVEngineState(status string) string {
	switch {
	case status == "disabled" || status == "":
		return engineStateOff
	case status == "connected" || status == "ok":
		return engineStateReady
	case strings.HasPrefix(status, "unknown"):
		return engineStateStarting
	default:
		return engineStateUnreachable
	}
}

// yaraEngineState maps the three YARA facts onto an engine state. A node with
// no rules directory never asked for YARA, so it is "off" rather than
// "no_rules" even though the engine switch defaults to on.
func yaraEngineState(switchedOn, dirConfigured bool, rules int) string {
	switch {
	case !dirConfigured && rules == 0:
		return engineStateOff
	case !switchedOn:
		return engineStateDisabled
	case rules == 0:
		return engineStateNoRules
	default:
		return engineStateReady
	}
}

// localEngineStates reads the state of the engines that run in this process.
// Memory reads, except ClamAVStatus, which is the same cached read /ready and
// the status endpoint already make (at most one coalesced ping per 30 s).
func localEngineStates() map[string]string {
	engines := map[string]string{
		engineClamAV: engineStateOff,
		engineYARA:   engineStateOff,
		engineDPI:    engineStateOff,
	}
	if dpiScanner != nil && dpiScanner.Enabled() {
		engines[engineDPI] = engineStateReady
	}
	// ClamAV and YARA run only through the initialised scanner; before Init
	// neither inspects anything, whatever is loaded.
	if globalSecScanner != nil && globalSecScanner.Enabled() {
		engines[engineClamAV] = clamAVEngineState(globalSecScanner.ClamAVStatus())
		engines[engineYARA] = yaraEngineState(yaraGetEnabled(), globalYARA.Dir() != "", globalYARA.Count())
	}
	return engines
}

// remoteEngineStates derives the engine states of a node that delegates
// scanning, from the scan service's own status reply. reachable is whether
// that reply arrived.
//
// A current scan service reports `engines_ready` itself, and its per-engine
// states are taken as they are (restricted to the known vocabulary: the reply
// is far-end data). An older one does not, so ClamAV and YARA are derived from
// the keys it has always sent and the rest is "unknown".
func remoteEngineStates(status map[string]interface{}, reachable bool) map[string]string {
	if !reachable {
		return map[string]string{engineRemote: engineStateUnreachable}
	}
	engines := map[string]string{engineRemote: engineStateReady}
	if reported := reportedEngineStates(status); reported != nil {
		for k, v := range reported {
			engines[k] = v
		}
		return engines
	}
	clam, _ := status["clamav_status"].(string)
	engines[engineClamAV] = clamAVEngineState(clam)
	engines[engineDPI] = engineStateUnknown
	rules, _ := status["yara_rules"].(float64)
	switchedOn, hasSwitch := status["yara_enabled"].(bool)
	switch {
	case hasSwitch && !switchedOn:
		engines[engineYARA] = engineStateDisabled
	case rules > 0:
		engines[engineYARA] = engineStateReady
	default:
		// Zero rules, and no way to tell whether a rules directory is set there.
		engines[engineYARA] = engineStateUnknown
	}
	return engines
}

// reportedEngineStates extracts engines_ready.engines from a scan service
// reply, keeping only known engines in known states. Nil when absent.
func reportedEngineStates(status map[string]interface{}) map[string]string {
	ready, ok := status["engines_ready"].(map[string]interface{})
	if !ok {
		return nil
	}
	raw, ok := ready["engines"].(map[string]interface{})
	if !ok {
		return nil
	}
	out := map[string]string{}
	for _, name := range []string{engineClamAV, engineYARA, engineDPI} {
		st, _ := raw[name].(string)
		if !knownEngineState(st) {
			st = engineStateUnknown
		}
		out[name] = st
	}
	return out
}

func knownEngineState(s string) bool {
	switch s {
	case engineStateReady, engineStateOff, engineStateDisabled, engineStateNoRules,
		engineStateUnreachable, engineStateStarting, engineStateUnknown:
		return true
	}
	return false
}

// remoteEnginesWorking reports whether the scan service behind a reachable
// remote scanner has at least one engine that can give a verdict, or does not
// say (an older service). "The service answers" is not "something scans".
func remoteEnginesWorking(engines map[string]string) bool {
	for _, name := range []string{engineClamAV, engineYARA, engineDPI} {
		if st := engines[name]; st == engineStateReady || st == engineStateUnknown {
			return true
		}
	}
	return false
}

// summarizeRemoteEngines is summarizeEngines for a delegating node. The remote
// service being reachable does not count as an active engine when it reports
// that none of its own engines is.
func summarizeRemoteEngines(engines map[string]string) engineReadiness {
	out := summarizeEngines(engines)
	if engines[engineRemote] != engineStateReady || remoteEnginesWorking(engines) {
		return out
	}
	if out.State == engineReadyOK {
		out.State = engineReadyWarn
		out.Summary = "The remote scan service answers but reports no active scan engine. Downloads and uploads are not checked for malware or content patterns. Threat feeds and policy rules still apply."
	}
	return out
}

// engineStateList renders "clamav=ready, dpi=off, yara=no_rules" for messages.
func engineStateList(engines map[string]string) string {
	parts := make([]string, 0, len(engines))
	for k, v := range engines {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// scanEnginesAction is the operator action for a non-ok engine row.
func scanEnginesAction(engines map[string]string) string {
	var acts []string
	if engines[engineYARA] == engineStateNoRules {
		acts = append(acts, "Add rule files (*.yar or *.yara) to the YARA rules directory, or create rules under Content & Scanning, then use Reload YARA Rules. Rule files that failed to load are listed there as warnings.")
	}
	switch engines[engineClamAV] {
	case engineStateUnreachable:
		acts = append(acts, "Restore the ClamAV daemon (service running, address reachable from this node). The clamav_scan row has the details.")
	case engineStateStarting:
		acts = append(acts, "Wait a few seconds and reload this page. If ClamAV still has not answered, check that the daemon is running.")
	}
	if len(acts) > 0 {
		return strings.Join(acts, " ")
	}
	return "If this node should scan content, configure at least one engine: ClamAV (-clamav-addr), a YARA rules directory with rules (-yara-rules-dir), or content patterns under Content & Scanning. If this node is not meant to scan content, no action is needed and this row stays as a reminder."
}

// checkScanEngines returns the engine-readiness row for a node that scans in
// its own process. A delegating node reports through checkRemoteScanService
// instead, so it contributes nothing here.
func checkScanEngines() []OperatorContractCheck {
	if globalRemoteScanner != nil && globalRemoteScanner.Enabled() {
		return nil
	}
	engines := localEngineStates()
	r := summarizeEngines(engines)
	row := OperatorContractCheck{
		Code:    scanEnginesCode,
		Status:  diagOK,
		Message: r.Summary + " (" + engineStateList(engines) + ")",
	}
	if r.State != engineReadyOK {
		row.Status = diagWarn
		row.OperatorAction = scanEnginesAction(engines)
	}
	return []OperatorContractCheck{row}
}

// checkBodyScanHealth gathers the body-scanning rows of the operator contract:
// an unreachable ClamAV daemon, a scan service with a narrower window, the
// remote scan service's reachability, and engine readiness. One call so
// buildOperatorContract's statement count does not grow with each row.
func checkBodyScanHealth() []OperatorContractCheck {
	rows := append(checkClamAVScan(), checkScanSidecarWindow()...)
	rows = append(rows, checkRemoteScanService()...)
	return append(rows, checkScanEngines()...)
}
