package main

// install_posture_diagnostics.go — ADR-0066 RC6 (installer half): a trust
// override used at install time is reported by the running appliance.
//
// scripts/install.sh adds one line per run to a host record naming the
// trust overrides it set (record_install_posture: names only, an empty
// list as proof of none) and copies the record into /data once the stack is
// up (persist_install_posture). Before this, CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE
// (root-runs an unverified image's agent installer and binary) and the other
// overrides printed a terminal warning and left nothing behind.
//
// The record is surfaced where break-glass posture is: a warn row in the
// operator diagnostics report. It is read-only here and acknowledged on the
// host (delete the record) — never from the admin API, which a compromised
// admin session would otherwise use to hide it. The record is a trace, not a
// control: whoever has root on the host can remove it.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// installPostureFile is the record the installer copies into the data dir.
const installPostureFile = "install_posture.jsonl"

// installPostureMaxCleanRuns is how many clean runs record_install_posture
// keeps (its max=50; TestInstallScript_InstallPostureRecordIsBounded holds them
// equal). Runs that used an override are never trimmed.
const installPostureMaxCleanRuns = 50

// maxInstallPostureBytes bounds the read: 50 clean lines plus a few hundred
// override runs fit; beyond that the record is reported unreadable, not clean.
const maxInstallPostureBytes = 64 << 10

// installPostureKeys is the exact key set of a record line. encoding/json
// matches keys case-insensitively (last one wins), so DisallowUnknownFields
// alone would let `"Trust_Overrides":[…],"trust_overrides":[]` hide a run.
var installPostureKeys = map[string]bool{"schema": true, "at": true, "installer": true, "trust_overrides": true}

// installPostureName is the shape of a recorded override name.
var installPostureName = regexp.MustCompile(`^CULVERT_[A-Z0-9_]{1,64}$`)

// installPostureRun is one record line, as record_install_posture writes it.
type installPostureRun struct {
	Schema         int      `json:"schema"`
	At             string   `json:"at"`
	Installer      string   `json:"installer"`
	TrustOverrides []string `json:"trust_overrides"`
}

// errInstallPostureShape is a record that is not what the installer writes.
var errInstallPostureShape = errors.New("a line is not an install run record")

// readInstallPosture reads the record. An absent record is no runs; anything
// else that is not the installer's format is an error, never "no overrides".
func readInstallPosture(path string) ([]installPostureRun, error) {
	// Lstat first: a FIFO would block the diagnostics request in Open, and the
	// installer only ever writes a regular file (never a link) here.
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (%s)", st.Mode().Type())
	}
	f, err := os.Open(path) // #nosec G304 -- fixed name under the trusted dataDir
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxInstallPostureBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if len(b) > maxInstallPostureBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxInstallPostureBytes)
	}
	var runs []installPostureRun
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		run, err := parseInstallPostureRun(line)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	}
	return runs, nil
}

func parseInstallPostureRun(line []byte) (installPostureRun, error) {
	var run installPostureRun
	if !installPostureKeysExact(line) {
		return run, errInstallPostureShape
	}
	// json.Unmarshal also rejects trailing data after the object, which a
	// Decoder would leave unread.
	if json.Unmarshal(line, &run) != nil || run.Schema != 1 || run.Installer == "" || run.TrustOverrides == nil {
		return run, errInstallPostureShape
	}
	if _, err := time.Parse(time.RFC3339, run.At); err != nil {
		return run, errInstallPostureShape
	}
	for _, n := range run.TrustOverrides {
		if !installPostureName.MatchString(n) {
			return run, errInstallPostureShape
		}
	}
	return run, nil
}

// installPostureKeysExact reports whether line is one JSON object whose
// top-level keys are exactly installPostureKeys, each once, byte for byte. It
// walks tokens rather than decoding into a map, so the record keeps its fixed
// declared shape.
func installPostureKeysExact(line []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(line))
	seen := map[string]bool{}
	depth, keyNext, closed := 0, false, false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return closed && len(seen) == len(installPostureKeys)
		}
		if err != nil || closed {
			return false
		}
		if k, isKey := tok.(string); isKey && depth == 1 && keyNext {
			if !installPostureKeys[k] || seen[k] {
				return false
			}
			seen[k], keyNext = true, false
			continue
		}
		depth, keyNext, closed = installPostureStep(tok, depth)
		if depth < 0 {
			return false
		}
	}
}

// installPostureStep advances installPostureKeysExact past one non-key token:
// the new depth (-1 when the top level is not an object), whether a top-level
// key comes next, and whether the top-level object just closed.
func installPostureStep(tok json.Token, depth int) (next int, keyNext, closed bool) {
	d, isDelim := tok.(json.Delim)
	switch {
	case isDelim && (d == '{' || d == '['):
		if depth == 0 && d != '{' {
			return -1, false, false
		}
		return depth + 1, depth == 0, false
	case isDelim:
		return depth - 1, depth == 2, depth == 1
	case depth == 0:
		return -1, false, false
	default:
		return depth, depth == 1, false
	}
}

// checkInstallTrustOverrides reports an install run that used a trust
// override. Contributes nothing when there is no record or every recorded run
// used none.
func checkInstallTrustOverrides() []OperatorContractCheck {
	if dataDir == "" {
		return nil
	}
	runs, err := readInstallPosture(filepath.Join(dataDir, installPostureFile))
	if err != nil {
		return []OperatorContractCheck{{
			Code:   "install_posture_unreadable",
			Status: diagWarn,
			Message: "the install posture record (" + installPostureFile + " in the data directory) cannot be read as the installer " +
				"writes it, so whether an install used a trust override is unknown",
			OperatorAction: "Re-run the installer without trust overrides to rewrite the record, or delete " + installPostureFile +
				" from the proxy data volume and $INSTALL_DIR/.install-posture.jsonl on the host if you have confirmed the install.",
		}}
	}
	last := -1
	names := map[string]bool{}
	for i := range runs {
		if len(runs[i].TrustOverrides) > 0 {
			last = i
			for _, n := range runs[i].TrustOverrides {
				names[n] = true
			}
		}
	}
	if last < 0 {
		return nil
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	return []OperatorContractCheck{{
		Code:   "install_trust_override",
		Status: diagWarn,
		Message: fmt.Sprintf("an install run at %s set installer trust override(s) %s: what they cover (the proxy image, the "+
			"maintenance agent installed as root, or the catalog verifier) may not have been verified the normal way, and a "+
			"later install run does not undo it",
			runs[last].At, strings.Join(list, ", ")),
		OperatorAction: "Treat this as break-glass. Re-running the installer is NOT a fix: it keeps an existing deployment's image " +
			"and an installed maintenance agent, and a repository chosen by override stays in the stack's .env and the agent's " +
			"config.toml. First confirm or restore each: update the proxy to a signature-verified release, reinstall the " +
			"maintenance agent from a signed release, and reset any overridden repository. Then acknowledge on the host by " +
			"deleting " + installPostureFile + " from the proxy data volume and $INSTALL_DIR/.install-posture.jsonl.",
	}}
}
