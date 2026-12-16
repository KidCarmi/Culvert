// Package config loads and validates the Maintenance Agent configuration
// from /etc/culvert-maint/config.toml. Validation is fail-closed: any
// missing-required key, unknown enum value, malformed duration / URL /
// regex, or non-absolute path causes Load to return an error rather than
// silently substituting a default.
//
// The contract is documented in roadmap/D1.6-maintenance-agent-
// implementation-plan.md § 1.3 (D1.6a slice).
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"
)

// PrivilegeMode selects how the agent is allowed to invoke `docker compose`.
type PrivilegeMode string

const (
	// PrivilegeSudoers — production default. The agent prepends `sudo`
	// to every `docker compose` invocation; /etc/sudoers.d/culvert-maint
	// bounds the privilege to a fixed allowlist.
	PrivilegeSudoers PrivilegeMode = "sudoers"

	// PrivilegeDockerGroupLab — dev/lab opt-in. The culvert-maint user
	// is in the `docker` group; effectively root-equivalent.
	PrivilegeDockerGroupLab PrivilegeMode = "docker_group_lab"
)

// Config is the parsed and validated agent configuration. Defaults are
// applied during Load; required-without-default keys cause Load to fail.
type Config struct {
	// Required. Directory containing the operator's docker-compose.yml.
	// Used as cwd for every `docker compose` invocation.
	ComposeProjectDir string

	// Filename within ComposeProjectDir. Default "docker-compose.yml".
	ComposeFile string

	// Optional second compose file (bare filename within ComposeProjectDir)
	// merged as `-f` on the proxy-recreate ONLY, so an opt-in override — the
	// maintenance-agent socket wiring in docker-compose.maint-agent.yml —
	// survives an agent-driven recreate. Empty ⇒ single-file recreate.
	ComposeOverrideFile string

	// UDS path. Default "/run/culvert-maint/culvert-maint.sock" (under the
	// systemd RuntimeDirectory the service user owns). Mode is fixed at
	// 0660 regardless of config.
	SocketPath string

	// State directory root. Default "/var/lib/culvert-maint".
	StateDir string

	// Privilege model. Default PrivilegeSudoers.
	PrivilegeMode PrivilegeMode

	// Host-published proxy endpoint for health checks.
	// Default "http://127.0.0.1:8080".
	HealthBaseURL *url.URL

	// Path on HealthBaseURL for liveness probe. Default "/health".
	HealthPath string

	// Path on HealthBaseURL for readiness probe. Default "/ready".
	ReadyPath string

	// Hard ceiling on a single operation. Default 30m.
	OperationTimeout time.Duration

	// Default per-stage timeout. Default 5m.
	StageTimeout time.Duration

	// InterruptedSettle is how long after the agent process started a
	// tag+recreate waits before it acts. Default 75s; 0 turns the wait off.
	// See parseInterruptedSettle.
	InterruptedSettle time.Duration

	// Retention for operations/<op_id>.log and audit.jsonl. Default 30.
	LogRetentionDays int

	// Backup-path policy: every --backup / --restore argument the agent
	// forwards to the cli service must, after filepath.Clean, have this
	// prefix. THIS IS THE PATH AS SEEN BY THE CLI CONTAINER, not the
	// host filesystem. Default "/backup".
	AllowedBackupDir string

	// Default upgrade-target image-ref allowlist (compiled regex).
	ImageAllowlist *regexp.Regexp

	// ProxyRepo is the repository the pinned-digest pull/tag are bound to
	// at the sudo boundary (P1.4). A pinned upgrade/rollback ref must be
	// `<ProxyRepo>@sha256:<64hex>`. Default "ghcr.io/kidcarmi/culvert".
	// MUST describe the same repository as ImageAllowlist.
	ProxyRepo string

	// AllowPeers is the closed list of UID-or-username tokens permitted
	// to connect to the agent's UDS. The agent refuses to start with
	// an empty list. The CLI flag --allow-peers is now removed; this
	// is the single config surface.
	AllowPeers []string

	// ReconcileOnStartup selects what the agent does with an interrupted
	// image change it finds in the crash journal at startup (contract
	// AGT-900). Default ReconcileConverge (owner direction of 2026-11-28,
	// after the combined real-Docker qualification of ADR-0062's closure):
	// run the conservative converge reconcile (server/startup_reconcile.go),
	// which changes Docker only where the journal and Docker together prove
	// what is safe (bring back the recorded prior image, finish an armed
	// rollback, adopt a verified target), defers while Docker cannot be read,
	// and reports everything else as recovery_required. ReconcileOff, set
	// explicitly, is the operator's override: report only and change nothing
	// in Docker (AGT-004).
	//
	// Startup-only: it is read once per start and never changed in a running
	// agent. Besides config.toml it can come from the remote recovery-policy
	// overlay (overlay.go; docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md),
	// which PUT /v1/policy writes and the next start applies: below config.toml
	// (an explicit key here pins it) and never under policy_lock. Its
	// configured, effective and pending values, and where the effective one
	// came from, are surfaced in GET /v1/status `policy`, which the main app
	// relays to the Support panel; what the reconcile did is in `reconcile`
	// (absent when off).
	ReconcileOnStartup ReconcileMode

	// ResumeInterruptedGate lets the converge reconcile resume an interrupted
	// health gate of an upgrade's target (ADR-0062 slice 7): the agent died
	// while gating, or before gating, the target it had just started. Default
	// true with ReconcileConverge (owner direction of 2026-11-29: complete a
	// previously authorized operation whenever the existing evidence
	// establishes that doing so is safe), false with ReconcileOff. An explicit
	// false is the operator's override and keeps such a record reported; an
	// explicit true with ReconcileOff is refused. The evidence a resume needs
	// (server/reconcile_resume.go) is unchanged by the default. Same GUI-parity
	// deferral as ReconcileOnStartup.
	ResumeInterruptedGate bool

	// RuntimeHealthInterval is how often the runtime health observer samples
	// the running proxy (ADR-0062 slice 5): it reads the container and the
	// fixed tag, runs the production health probe, reads them again, and
	// records what it saw under <state_dir>/health. It never begins an
	// operation and never changes Docker. Zero (the default) turns it off:
	// it is new, unqualified traffic to Docker and to the proxy, and turning
	// it on for every install with an agent upgrade would change what an
	// appliance does without anyone asking. Same GUI-parity deferral as
	// ReconcileOnStartup; its result is surfaced read-only in GET /v1/status
	// `runtime_health` (absent when off).
	RuntimeHealthInterval time.Duration

	// RuntimeRecovery lets the agent put back the image an upgrade it
	// installed replaced, when that upgrade's image keeps failing its health
	// check at runtime (ADR-0062 slice 6; owner decision 2026-11-28: only
	// images this agent installed). Default RecoveryOff. RecoveryRestoreLastGated
	// is accepted only with RuntimeHealthInterval on: the observer's samples
	// are its only trigger and gated.json its only source of a restore image.
	// Same GUI-parity deferral as ReconcileOnStartup; its state is surfaced
	// read-only in GET /v1/status `runtime_recovery` (absent when off).
	RuntimeRecovery RecoveryMode

	// PolicyConfigured is what config.toml itself said for the four recovery
	// policy keys above, as validate read it ("" when the key is absent or
	// empty, which validate treats the same way). It is provenance only: the
	// effective values are the typed fields above, the ones the reconcile, the
	// observer and the recovery read. GET /v1/status `policy` reports both.
	PolicyConfigured PolicyConfigured

	// Digest identifies the config.toml bytes Load decoded: "sha256:<hex>".
	// Empty for a Config not built by Load.
	Digest string

	// PolicyLock is config.toml's policy_lock (default false: unlocked, owner
	// question Q1 of the write-path design, decided). True pins all four
	// recovery policy keys to config.toml and this build's defaults and
	// refuses every remote write (overlay.go). It is a host-trust setting:
	// never writable through any API, reported read-only.
	PolicyLock bool

	// PolicyOverlay is what this start did with the remote overlay
	// (ApplyPolicyOverlay). The zero value is a Config the overlay was never
	// applied to.
	PolicyOverlay OverlayStart

	// policyBase is config.toml's raw configuration, the base every overlay
	// merge starts from (ResolvePolicy). Nil for a Config not built by Load.
	policyBase *rawConfig
}

// PolicyConfigured is the raw, already validated, value of each recovery
// policy key in config.toml. An empty string means the key was not set.
type PolicyConfigured struct {
	ReconcileOnStartup    string
	ResumeInterruptedGate string // "true" or "false"
	RuntimeHealthInterval string
	RuntimeRecovery       string
}

// RecoveryMode is the closed set of runtime_recovery values.
type RecoveryMode string

const (
	// RecoveryOff never acts at runtime (the default).
	RecoveryOff RecoveryMode = "off"
	// RecoveryRestoreLastGated restores, under every admission condition of
	// ADR-0062 slice 6, the gated image an install of this agent replaced.
	RecoveryRestoreLastGated RecoveryMode = "restore_last_gated"
)

// ReconcileMode is the closed set of reconcile_on_startup values.
type ReconcileMode string

const (
	// ReconcileOff reports interrupted operations and changes nothing. It is
	// the explicit operator override; it is no longer the default.
	ReconcileOff ReconcileMode = "off"
	// ReconcileConverge runs the converge reconcile at startup (the default).
	ReconcileConverge ReconcileMode = "converge"
)

// IsAllowedBackupPath reports whether p (a path AS SEEN BY THE CLI
// CONTAINER) is allowed by AllowedBackupDir. Uses path-component
// containment: `/backup` allows `/backup` itself and `/backup/...`,
// but does NOT allow `/backup2` or `/backupOTHER`.
//
// Future D1.6b backup/restore handlers MUST go through this helper —
// a naive strings.HasPrefix check would let `/backup2/x` slip past a
// `/backup` policy.
func (c *Config) IsAllowedBackupPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	allowed := filepath.Clean(c.AllowedBackupDir)
	if clean == allowed {
		return true
	}
	prefix := allowed + string(filepath.Separator)
	return strings.HasPrefix(clean, prefix)
}

// rawConfig mirrors the TOML on-disk layout. Unknown keys cause Load to
// fail (toml.DecodeFile with strict mode).
type rawConfig struct {
	ComposeProjectDir   string   `toml:"compose_project_dir"`
	ComposeFile         string   `toml:"compose_file"`
	ComposeOverrideFile string   `toml:"compose_override_file"`
	SocketPath          string   `toml:"socket_path"`
	StateDir            string   `toml:"state_dir"`
	PrivilegeMode       string   `toml:"privilege_mode"`
	HealthBaseURL       string   `toml:"health_base_url"`
	HealthPath          string   `toml:"health_path"`
	ReadyPath           string   `toml:"ready_path"`
	OperationTimeout    string   `toml:"operation_timeout"`
	StageTimeout        string   `toml:"stage_timeout"`
	InterruptedSettle   string   `toml:"interrupted_settle"`
	LogRetentionDays    *int     `toml:"log_retention_days"`
	AllowedBackupDir    string   `toml:"allowed_backup_dir"`
	ImageAllowlist      string   `toml:"image_allowlist"`
	ProxyRepo           string   `toml:"proxy_repo"`
	AllowPeers          []string `toml:"allow_peers"`
	ReconcileOnStartup  string   `toml:"reconcile_on_startup"`
	ResumeInterrupted   *bool    `toml:"resume_interrupted_gate"` // nil: the mode's default
	RuntimeHealth       string   `toml:"runtime_health_interval"`
	RuntimeRecovery     string   `toml:"runtime_recovery"`
	PolicyLock          *bool    `toml:"policy_lock"`
}

const (
	defaultComposeFile      = "docker-compose.yml"
	defaultSocketPath       = "/run/culvert-maint/culvert-maint.sock"
	defaultStateDir         = "/var/lib/culvert-maint"
	defaultPrivilegeMode    = string(PrivilegeSudoers)
	defaultHealthBaseURL    = "http://127.0.0.1:8080"
	defaultHealthPath       = "/health"
	defaultReadyPath        = "/ready"
	defaultOperationTimeout = "30m"
	defaultStageTimeout     = "5m"
	// 60s is the proxy's stop_grace_period in docker-compose.yml; the rest is
	// Docker's own margin after it escalates to SIGKILL.
	defaultInterruptedSettle = "75s"
	defaultLogRetention      = 30
	defaultAllowedBackupDir  = "/backup"
	defaultImageAllowlist    = `^ghcr\.io/kidcarmi/culvert(:[A-Za-z0-9._-]+|@sha256:[a-f0-9]{64})$`
	defaultProxyRepo         = "ghcr.io/kidcarmi/culvert"
)

// proxyRepoShapeRE bounds a repository reference: it must look like a
// docker repo (optional registry host[:port], path segments), with no
// whitespace, `@`, or tag — a bare repo only. This is the literal the
// compose-cli wrapper's pull/tag subcommands bind to (install.sh renders it
// into the wrapper and enforces this same shape), so a malformed value must
// never reach the privilege boundary.
var proxyRepoShapeRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:-]{0,254}$`)

// Load reads, parses, and validates the config at path. Returns the
// Config on success, or an error describing exactly which key failed.
// On any failure, the agent must NOT proceed with partial defaults.
func Load(path string) (*Config, error) {
	raw, digest, err := readFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := validate(raw)
	if err != nil {
		return nil, err
	}
	cfg.Digest = digest
	cfg.policyBase = raw
	return cfg, nil
}

// readFile loads the TOML file with strict decoding (unknown keys fail) and
// returns the digest of exactly the bytes it decoded (one read, so the digest
// cannot describe a different version of the file than the values).
func readFile(path string) (*rawConfig, string, error) {
	if path == "" {
		return nil, "", errors.New("config: path is empty")
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the operator-supplied --config path; root-owned, read once at startup
	if err != nil {
		return nil, "", fmt.Errorf("config: parse %s: %w", path, err)
	}
	var raw rawConfig
	md, err := toml.Decode(string(b), &raw)
	if err != nil {
		return nil, "", fmt.Errorf("config: parse %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return nil, "", fmt.Errorf("config: unknown key(s) in %s: %s", path, strings.Join(keys, ", "))
	}
	sum := sha256.Sum256(b)
	return &raw, "sha256:" + hex.EncodeToString(sum[:]), nil
}

// validateComposeFile enforces the acceptance set packaging/culvert-maint/
// install.sh applies to compose_file before rendering the sudoers allowlist:
// a bare filename (no '/' or '\\'), not "." or ".." (the runner joins it under
// compose_project_dir, so those would name the dir itself or its parent), and
// none of reject_unsafe's characters (control chars, space, tab, quotes, '|').
// Kept byte-identical to the installer so a hand-edit the installer would
// refuse also fails here, at Load, instead of at every later sudo/compose call.
func validateComposeFile(cf string) error {
	if cf != filepath.Base(cf) || strings.ContainsAny(cf, "/\\") || cf == "." || cf == ".." {
		return fmt.Errorf("config: compose_file must be a bare filename, got %q", cf)
	}
	for _, r := range cf {
		if r == ' ' || r == '\t' || unicode.IsControl(r) {
			return fmt.Errorf("config: compose_file must not contain whitespace or control characters, got %q", cf)
		}
	}
	if strings.ContainsAny(cf, "\"'|") {
		return fmt.Errorf("config: compose_file must not contain quotes or '|', got %q", cf)
	}
	return nil
}

// validate applies defaults and runs all fail-closed checks. Many
// independent checks live here; splitting per field would scatter the
// "this key, this rule" logic without making it more readable.
//
//nolint:cyclop,gocognit,funlen // 13 fail-closed checks, one per config key
func validate(raw *rawConfig) (*Config, error) {
	cfg := &Config{}

	// compose_project_dir — required, no default.
	if strings.TrimSpace(raw.ComposeProjectDir) == "" {
		return nil, errors.New("config: compose_project_dir is required")
	}
	if !filepath.IsAbs(raw.ComposeProjectDir) {
		return nil, fmt.Errorf("config: compose_project_dir must be absolute: %q", raw.ComposeProjectDir)
	}
	cfg.ComposeProjectDir = filepath.Clean(raw.ComposeProjectDir)

	// compose_file — default docker-compose.yml. Must be a base name
	// (no path separator) so it joins safely under compose_project_dir.
	cf := raw.ComposeFile
	if cf == "" {
		cf = defaultComposeFile
	}
	if err := validateComposeFile(cf); err != nil {
		return nil, err
	}
	cfg.ComposeFile = cf

	// compose_override_file — OPTIONAL, no default. When set it is merged as a
	// second `-f` on the proxy-recreate ONLY (so an opt-in override such as the
	// maintenance-agent socket wiring survives an agent-driven recreate). It
	// flows into a sudoers literal, so validate it STRICTER than compose_file:
	// bare filename, reject "." / "..", and reject equality with compose_file.
	if of := strings.TrimSpace(raw.ComposeOverrideFile); of != "" {
		if of != filepath.Base(of) || strings.ContainsAny(of, "/\\") || of == "." || of == ".." {
			return nil, fmt.Errorf("config: compose_override_file must be a bare filename, got %q", of)
		}
		// It becomes a sudoers literal + argv token: reject internal whitespace /
		// control chars (whitespace would split the sudo arg match) and shell
		// metacharacters. This char set is kept byte-identical to the runner's
		// validateComposeFilenames AND to the installer's compose_override_file
		// checks (reject_unsafe + its metachar case), so a value that installs
		// also starts the agent.
		for _, r := range of {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return nil, fmt.Errorf("config: compose_override_file must not contain whitespace or control characters, got %q", of)
			}
		}
		if strings.ContainsAny(of, "\"'|;&$`<>*?(){}") {
			return nil, fmt.Errorf("config: compose_override_file must not contain shell metacharacters, got %q", of)
		}
		if of == cf {
			return nil, fmt.Errorf("config: compose_override_file must differ from compose_file, got %q", of)
		}
		cfg.ComposeOverrideFile = of
	}

	// socket_path — default /run/culvert-maint/culvert-maint.sock. Must be absolute.
	sp := raw.SocketPath
	if sp == "" {
		sp = defaultSocketPath
	}
	if !filepath.IsAbs(sp) {
		return nil, fmt.Errorf("config: socket_path must be absolute: %q", sp)
	}
	cfg.SocketPath = filepath.Clean(sp)

	// state_dir — default /var/lib/culvert-maint. Must be absolute.
	sd := raw.StateDir
	if sd == "" {
		sd = defaultStateDir
	}
	if !filepath.IsAbs(sd) {
		return nil, fmt.Errorf("config: state_dir must be absolute: %q", sd)
	}
	cfg.StateDir = filepath.Clean(sd)

	// privilege_mode — default sudoers. Closed enum.
	pm := raw.PrivilegeMode
	if pm == "" {
		pm = defaultPrivilegeMode
	}
	switch PrivilegeMode(pm) {
	case PrivilegeSudoers, PrivilegeDockerGroupLab:
		cfg.PrivilegeMode = PrivilegeMode(pm)
	default:
		return nil, fmt.Errorf("config: privilege_mode must be %q or %q, got %q",
			PrivilegeSudoers, PrivilegeDockerGroupLab, pm)
	}

	// health_base_url — default http://127.0.0.1:8080. Must parse.
	hbu := raw.HealthBaseURL
	if hbu == "" {
		hbu = defaultHealthBaseURL
	}
	hu, err := url.Parse(hbu)
	if err != nil {
		return nil, fmt.Errorf("config: health_base_url is malformed: %w", err)
	}
	if hu.Scheme != "http" && hu.Scheme != "https" {
		return nil, fmt.Errorf("config: health_base_url scheme must be http or https, got %q", hu.Scheme)
	}
	if hu.Host == "" {
		return nil, fmt.Errorf("config: health_base_url must have a host: %q", hbu)
	}
	cfg.HealthBaseURL = hu

	// health_path / ready_path — default /health and /ready. Must
	// start with /, must not contain control chars, spaces, or tabs.
	// Trailing slashes and double slashes are NOT rejected (the HTTP
	// client tolerates them); operators who want to assert canonical
	// shape can do so out of band.
	hp, herr := validateHealthPath("health_path", raw.HealthPath, defaultHealthPath)
	if herr != nil {
		return nil, herr
	}
	cfg.HealthPath = hp

	rp, rerr := validateHealthPath("ready_path", raw.ReadyPath, defaultReadyPath)
	if rerr != nil {
		return nil, rerr
	}
	cfg.ReadyPath = rp

	// operation_timeout — default 30m. time.ParseDuration; positive.
	ot := raw.OperationTimeout
	if ot == "" {
		ot = defaultOperationTimeout
	}
	d, err := time.ParseDuration(ot)
	if err != nil {
		return nil, fmt.Errorf("config: operation_timeout is malformed: %w", err)
	}
	if d <= 0 {
		return nil, fmt.Errorf("config: operation_timeout must be positive, got %s", d)
	}
	cfg.OperationTimeout = d

	// stage_timeout — default 5m. Same rules.
	st := raw.StageTimeout
	if st == "" {
		st = defaultStageTimeout
	}
	d2, err := time.ParseDuration(st)
	if err != nil {
		return nil, fmt.Errorf("config: stage_timeout is malformed: %w", err)
	}
	if d2 <= 0 {
		return nil, fmt.Errorf("config: stage_timeout must be positive, got %s", d2)
	}
	cfg.StageTimeout = d2

	if cfg.InterruptedSettle, err = parseInterruptedSettle(raw.InterruptedSettle, cfg.OperationTimeout); err != nil {
		return nil, err
	}

	// log_retention_days — default 30. Must be > 0 if present.
	lr := defaultLogRetention
	if raw.LogRetentionDays != nil {
		if *raw.LogRetentionDays <= 0 {
			return nil, fmt.Errorf("config: log_retention_days must be positive, got %d", *raw.LogRetentionDays)
		}
		lr = *raw.LogRetentionDays
	}
	cfg.LogRetentionDays = lr

	// allowed_backup_dir — default /backup. Must be absolute.
	abd := raw.AllowedBackupDir
	if abd == "" {
		abd = defaultAllowedBackupDir
	}
	if !filepath.IsAbs(abd) {
		return nil, fmt.Errorf("config: allowed_backup_dir must be absolute: %q", abd)
	}
	cfg.AllowedBackupDir = filepath.Clean(abd)

	// image_allowlist — default per the plan. Must compile.
	ial := raw.ImageAllowlist
	if ial == "" {
		ial = defaultImageAllowlist
	}
	rx, err := regexp.Compile(ial)
	if err != nil {
		return nil, fmt.Errorf("config: image_allowlist is not a valid regex: %w", err)
	}
	cfg.ImageAllowlist = rx

	// proxy_repo — default ghcr.io/kidcarmi/culvert. Bare repo shape only
	// (no tag, no @digest, no whitespace); it is the literal the sudoers
	// pull/tag pattern binds to (P1.4). Operators MUST keep it consistent
	// with image_allowlist; install.sh surfaces a mismatch.
	pr := strings.TrimSpace(raw.ProxyRepo)
	if pr == "" {
		pr = defaultProxyRepo
	}
	if strings.ContainsAny(pr, "@") || strings.Contains(pr, "sha256:") {
		return nil, fmt.Errorf("config: proxy_repo must be a bare repository (no @digest), got %q", pr)
	}
	// Reject a TAG (a ':' after the final '/'). A registry host:port colon
	// (which appears BEFORE the path's first '/') is still allowed. A tagged
	// proxy_repo would make every apply/rollback fail repo-bound validation:
	// resolve_target builds the pin as `<repo-without-tag>@sha256:…`, which
	// could never match a `<repo>:<tag>`-bound runner/sudoers pattern.
	if i := strings.LastIndexByte(pr, '/'); strings.IndexByte(pr[i+1:], ':') >= 0 {
		return nil, fmt.Errorf("config: proxy_repo must not include a tag (no ':' after the final '/'); registry host:port before the path is allowed, got %q", pr)
	}
	if !proxyRepoShapeRE.MatchString(pr) {
		return nil, fmt.Errorf("config: proxy_repo has an invalid repository shape: %q", pr)
	}
	cfg.ProxyRepo = pr

	// allow_peers — required, no default. Validated only as non-empty
	// shape here; the resolution to a concrete UID set happens in
	// internal/auth.NewPolicy at startup.
	if len(raw.AllowPeers) == 0 {
		return nil, errors.New("config: allow_peers is required (UID or username allowlist)")
	}
	for i, p := range raw.AllowPeers {
		t := strings.TrimSpace(p)
		if t == "" {
			return nil, fmt.Errorf("config: allow_peers[%d] is empty", i)
		}
		if strings.ContainsAny(t, "\n\r\t") {
			return nil, fmt.Errorf("config: allow_peers[%d] contains whitespace control chars: %q", i, p)
		}
		cfg.AllowPeers = append(cfg.AllowPeers, t)
	}

	mode, err := validateReconcileMode(raw.ReconcileOnStartup)
	if err != nil {
		return nil, err
	}
	cfg.ReconcileOnStartup = mode
	if cfg.ResumeInterruptedGate, err = resolveResumeInterrupted(raw.ResumeInterrupted, mode); err != nil {
		return nil, err
	}

	if cfg.RuntimeHealthInterval, err = parseRuntimeHealthInterval(raw.RuntimeHealth); err != nil {
		return nil, err
	}
	if cfg.RuntimeRecovery, err = parseRuntimeRecovery(raw.RuntimeRecovery, cfg.RuntimeHealthInterval); err != nil {
		return nil, err
	}
	cfg.PolicyConfigured = policyConfigured(raw)
	cfg.PolicyLock = raw.PolicyLock != nil && *raw.PolicyLock

	return cfg, nil
}

// policyConfigured records what config.toml said for the recovery policy keys.
// Called only after every one of them validated, so each value is one Load
// accepted. It decides no value: the effective ones are resolved above.
func policyConfigured(raw *rawConfig) PolicyConfigured {
	pc := PolicyConfigured{
		ReconcileOnStartup:    raw.ReconcileOnStartup,
		RuntimeHealthInterval: raw.RuntimeHealth,
		RuntimeRecovery:       raw.RuntimeRecovery,
	}
	if raw.ResumeInterrupted != nil {
		pc.ResumeInterruptedGate = strconv.FormatBool(*raw.ResumeInterrupted)
	}
	return pc
}

// parseRuntimeRecovery reads runtime_recovery. Absent or empty is off; any
// other value outside the closed set fails Load, and so does a recovery
// without the observer that triggers it (a switch silently ignored misleads
// whoever set it).
func parseRuntimeRecovery(raw string, healthEvery time.Duration) (RecoveryMode, error) {
	switch RecoveryMode(raw) {
	case "", RecoveryOff:
		return RecoveryOff, nil
	case RecoveryRestoreLastGated:
		if healthEvery <= 0 {
			return "", fmt.Errorf(`config: runtime_recovery = %q requires runtime_health_interval on`, RecoveryRestoreLastGated)
		}
		return RecoveryRestoreLastGated, nil
	}
	return "", fmt.Errorf("config: runtime_recovery must be %q or %q, got %q", RecoveryOff, RecoveryRestoreLastGated, raw)
}

// Bounds of runtime_health_interval when it is on. The lower bound keeps a
// sample (two Docker reads, a probe of up to its 30s budget, two more reads)
// well inside one interval; the upper one keeps "stale" meaningful.
const (
	minRuntimeHealthInterval = time.Minute
	maxRuntimeHealthInterval = 24 * time.Hour
)

// parseRuntimeHealthInterval reads runtime_health_interval. Absent, empty or
// zero is off.
func parseRuntimeHealthInterval(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("config: runtime_health_interval is malformed: %w", err)
	}
	switch {
	case d == 0:
		return 0, nil
	case d < minRuntimeHealthInterval || d > maxRuntimeHealthInterval:
		return 0, fmt.Errorf("config: runtime_health_interval must be 0 (off) or between %s and %s, got %s", minRuntimeHealthInterval, maxRuntimeHealthInterval, d)
	}
	return d, nil
}

// resolveResumeInterrupted maps resume_interrupted_gate onto its value for
// mode. Absent: true with converge, false with off (an off agent runs no
// reconcile, so there is nothing to resume). An explicit value wins, except
// that an explicit true with off is refused: a safety switch that is silently
// ignored misleads whoever set it.
func resolveResumeInterrupted(v *bool, mode ReconcileMode) (bool, error) {
	if v == nil {
		return mode == ReconcileConverge, nil
	}
	if *v && mode != ReconcileConverge {
		return false, fmt.Errorf(`resume_interrupted_gate = true requires reconcile_on_startup = %q`, ReconcileConverge)
	}
	return *v, nil
}

// validateReconcileMode maps reconcile_on_startup onto the closed set. Absent
// or empty is "converge" (the default); "off" is kept as the explicit
// override; any other value — including a mode this build does not
// implement, such as an adopt-anything variant — fails Load, so a typo can
// never silently leave the operator on a different behaviour than intended.
func validateReconcileMode(v string) (ReconcileMode, error) {
	switch ReconcileMode(v) {
	case "", ReconcileConverge:
		return ReconcileConverge, nil
	case ReconcileOff:
		return ReconcileOff, nil
	default:
		return "", fmt.Errorf("config: reconcile_on_startup must be %q or %q, got %q", ReconcileOff, ReconcileConverge, v)
	}
}

// validateHealthPath returns either the supplied path (if non-empty
// and well-formed) or the default. Rejects values with control
// characters or whitespace, paths that don't start with '/', and
// trailing slashes (Compose paths are bare).
func validateHealthPath(name, supplied, def string) (string, error) {
	v := supplied
	if v == "" {
		v = def
	}
	if !strings.HasPrefix(v, "/") {
		return "", fmt.Errorf("config: %s must start with /, got %q", name, v)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7F || r == ' ' || r == '\t' {
			return "", fmt.Errorf("config: %s contains control or whitespace char: %q", name, v)
		}
	}
	return v, nil
}

// parseInterruptedSettle reads interrupted_settle.
//
// When the agent dies in the middle of an operation, systemd makes sure no
// docker command of that agent is still running when the next one starts, but
// dockerd carries on with the last request it received. For a container stop
// that lasts as long as the proxy takes to exit: up to its stop_grace_period,
// then SIGKILL. Until that is over, a container that looks fine can be on its
// way out, and an operation that recreates nothing would pass its health gate
// against it. The settle window is the bound on that request, counted from the
// start of the agent process: it must be longer than the proxy's
// stop_grace_period.
//
// It must also be shorter than operation_timeout: the wait happens inside the
// operation that tags and recreates, and one that could never outlast it
// would always fail.
func parseInterruptedSettle(raw string, operationTimeout time.Duration) (time.Duration, error) {
	if raw == "" {
		raw = defaultInterruptedSettle
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("config: interrupted_settle is malformed: %w", err)
	}
	if d < 0 {
		return 0, fmt.Errorf("config: interrupted_settle must not be negative, got %s", d)
	}
	if d >= operationTimeout {
		return 0, fmt.Errorf("config: interrupted_settle (%s) must be shorter than operation_timeout (%s): the wait runs inside the operation", d, operationTimeout)
	}
	return d, nil
}
