package main

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// Outcome of the most recent SIGHUP config-file reload, recorded so the
// Diagnostics panel can say what the log alone used to say. A refused reload
// keeps the running configuration (installSignalHandlers), so without this
// row an operator — or a GitOps pipeline that rewrote config.yaml and sent
// SIGHUP — sees the old values in the GUI and has no signal that the new file
// was rejected short of reading the process log over SSH.
//
// Recording only: nothing here changes what a reload applies or refuses.
const (
	configReloadApplied       = "applied"
	configReloadUnreadable    = "unreadable"
	configReloadParse         = "parse"
	configReloadValidate      = "validate"
	configReloadNoConfigPath  = "no_config_path"
	configFileReloadCheckCode = "config_file_reload"
)

type configFileReloadStatus struct {
	At      time.Time
	Outcome string
}

var configFileReloadState atomic.Pointer[configFileReloadStatus]

// recordConfigFileReload stores the outcome of one SIGHUP reload attempt.
func recordConfigFileReload(outcome string) {
	configFileReloadState.Store(&configFileReloadStatus{At: time.Now().UTC(), Outcome: outcome})
}

// classifyConfigFileReloadErr maps a loadFileConfig error to a coarse class.
// The error text itself is never stored: a YAML decode error can quote file
// content, and Diagnostics is readable below the admin role.
func classifyConfigFileReloadErr(err error) string {
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "validate "):
		return configReloadValidate
	case strings.HasPrefix(msg, "parse "):
		return configReloadParse
	default:
		return configReloadUnreadable
	}
}

var configFileReloadRefusal = map[string]string{
	configReloadUnreadable:   "the config file could not be opened",
	configReloadParse:        "the config file is not valid YAML or contains an unknown key",
	configReloadValidate:     "the config file parsed but failed validation",
	configReloadNoConfigPath: "the process was started without -config, so there is no file to reload",
}

// checkConfigFileReload reports the last SIGHUP reload outcome. Reads one
// atomic pointer; no I/O.
func checkConfigFileReload() OperatorContractCheck {
	st := configFileReloadState.Load()
	if st == nil {
		return OperatorContractCheck{
			Code:    configFileReloadCheckCode,
			Status:  diagOK,
			Message: "No config-file reload (SIGHUP) has been requested since startup.",
		}
	}
	when := st.At.Format(time.RFC3339)
	if st.Outcome == configReloadApplied {
		return OperatorContractCheck{
			Code:    configFileReloadCheckCode,
			Status:  diagOK,
			Message: "Last config-file reload (SIGHUP) at " + when + " was accepted and applied.",
		}
	}
	reason, ok := configFileReloadRefusal[st.Outcome]
	if !ok {
		reason = "the reload was refused"
	}
	if st.Outcome == configReloadNoConfigPath {
		return OperatorContractCheck{
			Code:   configFileReloadCheckCode,
			Status: diagWarn,
			Message: fmt.Sprintf("A config-file reload (SIGHUP) at %s did nothing: %s. "+
				"Settings managed from this GUI or the REST API are unaffected.", when, reason),
			OperatorAction: "Make the change from the admin GUI or REST API, or start Culvert with -config " +
				"if config.yaml is meant to be the source for this setting.",
		}
	}
	return OperatorContractCheck{
		Code:   configFileReloadCheckCode,
		Status: diagWarn,
		Message: fmt.Sprintf("The last config-file reload (SIGHUP) at %s was REFUSED: %s. "+
			"The node is still running the configuration it had before; edits in that file are not in effect.",
			when, reason),
		OperatorAction: "Correct config.yaml and request the reload again; this row turns OK once a reload " +
			"is accepted. The exact parser or validator message is in the \"Config reload error\" log line " +
			"(also captured in a support bundle).",
	}
}
