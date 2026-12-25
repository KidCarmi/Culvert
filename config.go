package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/goccy/go-yaml"
)

// FileConfig mirrors the YAML structure of config.yaml.
// CLI flags always override file values.
type FileConfig struct {
	Proxy struct {
		Port                  int      `yaml:"port"`
		UIPort                int      `yaml:"ui_port"`
		Blocklist             string   `yaml:"blocklist"`
		LogFile               string   `yaml:"log_file"`
		LogMaxMB              int      `yaml:"log_max_mb"`
		TLSCert               string   `yaml:"tls_cert"`                // path to TLS cert for UI
		TLSKey                string   `yaml:"tls_key"`                 // path to TLS key for UI
		UISANs                []string `yaml:"ui_sans"`                 // additional SANs for self-signed cert (IPs or hostnames)
		SOCKS5Port            int      `yaml:"socks5_port"`             // 0 = disabled
		SOCKS5Bind            string   `yaml:"socks5_bind"`             // IP literal to bind the SOCKS5 listener to (e.g. "127.0.0.1"); empty = all interfaces (startup-only)
		SOCKS5PolicyMode      string   `yaml:"socks5_policy_mode"`      // RETIRED (SWG-901): SOCKS5 always enforces. "" and "enforce" load (enforce is inert, logged as retired); "shadow", "legacy" and anything else stop startup. Kept only so the retirement is reported; see socks5_policy.go
		MetricsToken          string   `yaml:"metrics_token"`           // Bearer token for /metrics; empty=open
		PolicyFile            string   `yaml:"policy_file"`             // JSON file for PBAC policy rules
		CAPath                string   `yaml:"ca_path"`                 // Path for encrypted Root CA bundle
		SSLBypassFile         string   `yaml:"ssl_bypass_file"`         // JSON file for persistent/dynamic SSL bypass patterns
		SSLBypassPatterns     []string `yaml:"ssl_bypass_patterns"`     // Initial patterns (seeded into ssl_bypass_file on first run)
		ContentScanFile       string   `yaml:"content_scan_file"`       // JSON file for persistent DPI signature patterns. Deprecated: use dpi_file (DPIFile below).
		ContentScanPatterns   []string `yaml:"content_scan_patterns"`   // Initial DPI patterns. Deprecated: use dpi_patterns (DPIPatterns below).
		DPIFile               string   `yaml:"dpi_file"`                // JSON file for persistent DPI signature patterns (canonical key; content_scan_file is a deprecated alias)
		DPIPatterns           []string `yaml:"dpi_patterns"`            // Initial DPI patterns, seeded into dpi_file on first run (canonical key; content_scan_patterns is a deprecated alias)
		GeoIPDB               string   `yaml:"geoip_db"`                // Path to a country MMDB database; empty = GeoIP disabled
		IdPProfilesFile       string   `yaml:"idp_profiles_file"`       // JSON file for generic IdP profiles
		URLCategoriesFile     string   `yaml:"url_categories_file"`     // JSON file for dynamic URL categories (host lists per category)
		BaseURL               string   `yaml:"base_url"`                // External base URL for OIDC/SAML callbacks (e.g. "https://proxy.corp.com:9090")
		TrustForwardedHeaders bool     `yaml:"trust_forwarded_headers"` // Trust X-Forwarded-* headers (enable when behind reverse proxy)
		TrustedProxyCIDRs     []string `yaml:"trusted_proxy_cidrs"`     // IPs/CIDRs of reverse proxies whose X-Forwarded-For is trusted for admin-UI client-IP (RISK-019); empty = never trust XFF
		BlocklistFeedURL      string   `yaml:"blocklist_feed_url"`      // URL to auto-sync blocklist from (one domain per line)
		BlocklistFeedInterval string   `yaml:"blocklist_feed_interval"` // sync interval (e.g. "24h"); default 24h
		FileProfilesFile      string   `yaml:"fileprofiles_file"`       // JSON file for dynamic file extension profiles
		ClientCertFile        string   `yaml:"client_cert_file"`        // Client TLS cert for upstream mTLS
		ClientKeyFile         string   `yaml:"client_key_file"`         // Client TLS key for upstream mTLS
		OCSPCheck             bool     `yaml:"ocsp_check"`              // Enable OCSP revocation checking for upstream certs
	} `yaml:"proxy"`
	Auth struct {
		User string `yaml:"user"`
		Pass string `yaml:"pass"`
	} `yaml:"auth"`
	Security struct {
		IPFilterMode  string   `yaml:"ip_filter_mode"`   // "allow" | "block" | ""
		IPList        []string `yaml:"ip_list"`          // IPs or CIDRs
		RateLimit     int      `yaml:"rate_limit"`       // max requests per minute (0=off). Deprecated: use rate_limit_rpm (RateLimitRPM below) — the name every other surface (admin API, CP->DP wire, config-version diff, /metrics) already uses (terminology governance T-29).
		RateLimitRPM  *int     `yaml:"rate_limit_rpm"`   // max requests per minute per IP (0=off); canonical key, matches rate_limit_rpm on every other surface. Pointer so an explicit "rate_limit_rpm: 0" (disable via the canonical key during a migration window where the deprecated rate_limit is still nonzero) is distinguishable from the key being absent — mirrors reconcileDeprecatedDPIKeys' use of slice nil-vs-non-nil for the same reason. rate_limit is a deprecated alias, reconciled in reconcileDeprecatedRateLimitKey.
		MaxConnsPerIP int      `yaml:"max_conns_per_ip"` // max concurrent connections per IP (0=off)
	} `yaml:"security"`

	// LDAP / Active Directory authentication backend.
	// When URL is set, LDAP auth is used instead of local username/password.
	LDAP LDAPConfig `yaml:"ldap"`

	// OIDC / OAuth2 token-introspection authentication backend.
	// When IntrospectionURL is set, OIDC auth is used instead of local auth.
	// LDAP takes precedence over OIDC if both are configured.
	OIDC OIDCConfig `yaml:"oidc"`

	// Rewrite defines header mutation rules applied to matching requests/responses.
	Rewrite []RewriteRule `yaml:"rewrite"`

	// FileBlock configures the file-extension block profile.
	// When Extensions is empty the built-in default list is loaded instead.
	FileBlock struct {
		Extensions []string `yaml:"extensions"`
	} `yaml:"file_block"`

	// Upstream proxy chaining with failover and circuit breaker.
	Upstream UpstreamConfig `yaml:"upstream"`

	// LogFormat controls the system-log output format: "text" (default) or "json".
	LogFormat string `yaml:"log_format"`

	// LogLevel sets the minimum log level: "DEBUG", "INFO" (default), "WARN", "ERROR".
	LogLevel string `yaml:"log_level"`

	// DefaultAction controls what happens when no policy rule matches a request.
	// "allow" (passthrough mode) or "deny" (zero-trust, default).
	// Use "allow" for initial setup; switch to "deny" once rules are configured.
	DefaultAction string `yaml:"default_action"`

	// AuditLogFile is the path for persistent JSONL audit log.
	// When empty audit events are kept in-memory only (lost on restart).
	AuditLogFile string `yaml:"audit_log_file"`

	// RequestLogFile is the path for persistent JSONL request log (Finding 6.1).
	// When empty, request logs are kept in-memory only (lost on restart).
	RequestLogFile string `yaml:"request_log_file"`

	// RequestLogMaxMB is the rotation size in MB for the request log file.
	// Default: 100 MB.
	RequestLogMaxMB int `yaml:"request_log_max_mb"`

	// LogStorePath enables the Badger-backed request-log HISTORY store at the
	// given directory. It survives restart and powers deep pagination and
	// retention in the admin Monitor view. Empty = history store disabled
	// (in-memory ring + optional JSONL only).
	LogStorePath string `yaml:"log_store_path"`

	// LogRetentionDays bounds history by age via a per-entry TTL. 0 = no age
	// limit (size cap and/or manual purge only). Runtime-adjustable from the
	// admin UI; changes apply to newly written entries.
	LogRetentionDays int `yaml:"log_retention_days"`

	// LogRetentionMaxGB bounds the history store's total logical size. When
	// exceeded, the oldest entries are purged. 0 = no size limit.
	LogRetentionMaxGB float64 `yaml:"log_retention_max_gb"`

	// SyslogAddr enables forwarding of all log lines and audit events to a
	// remote syslog server. Format: "udp://host:514" or "tcp://host:601".
	SyslogAddr string `yaml:"syslog_addr"`

	// SyslogFormat selects the syslog message format.
	// "rfc3164" (BSD syslog, default) or "rfc5424" (IETF structured syslog).
	// Modern SIEMs (Splunk HEC, Elastic, QRadar) prefer RFC 5424.
	SyslogFormat string `yaml:"syslog_format"`

	// OTLPEndpoint is the URL of an OpenTelemetry Collector OTLP/HTTP receiver.
	// Metrics are pushed as JSON to POST {endpoint}/v1/metrics and request
	// spans to POST {endpoint}/v1/traces, every 15s. The exporters dial
	// through the SSRF guard, so a private address is refused.
	// Example: "https://otlp.example.com:4318"
	OTLPEndpoint string `yaml:"otlp_endpoint"`

	// UIAllowIPs is an optional list of CIDRs/IPs allowed to access the admin
	// panel. Empty = allow from any IP address (default).
	UIAllowIPs []string `yaml:"ui_allow_ips"`

	// SessionTimeoutHours overrides the default 8-hour UI session lifetime.
	// Must be 1–168 (one hour to one week). Zero = use the default (8h).
	SessionTimeoutHours int `yaml:"session_timeout_hours"`

	// SessionSecret is a hex-encoded HMAC key for signing session cookies.
	// When set, all nodes behind a load balancer share the same signing key
	// so sessions are valid across nodes. If empty, a random key is generated
	// at startup (single-node only). Also readable from CULVERT_SESSION_SECRET.
	SessionSecret string `yaml:"session_secret"`

	// Update is retained as inert, parse-only surface. The legacy Docker
	// self-update sidecar was removed; nothing reads these fields. They stay
	// declared so an existing config file with an `update:` section still
	// parses (the YAML decoder uses DisallowUnknownField and would otherwise
	// fail closed at startup). Updates now flow through Release Management.
	Update struct {
		UpdaterURL   string   `yaml:"updater_url"`   // deprecated: ignored
		URLAllowlist []string `yaml:"url_allowlist"` // deprecated: ignored
	} `yaml:"update"`

	// Cluster configures Control Plane / Data Plane multi-node mode.
	// When Cluster.Role is "control-plane", this node starts a gRPC server
	// for Data Plane enrollment and config distribution.
	Cluster struct {
		Role     string `yaml:"role"`      // "control-plane" or "" (standalone); DP mode uses -enroll CLI
		GRPCAddr string `yaml:"grpc_addr"` // gRPC listen address (e.g. ":50051")
		CertFile string `yaml:"cert_file"` // TLS cert for gRPC mTLS (optional)
		KeyFile  string `yaml:"key_file"`  // TLS key for gRPC mTLS (optional)
		CAFile   string `yaml:"ca_file"`   // CA cert for client validation (optional)
		StateDB  string `yaml:"state_db"`  // Path to cluster.json (default: <dataDir>/cluster.json)
		// HA is configured at runtime from the admin GUI (Enable HA button) or
		// via --ha-join/--ha-token flags on the standby. No shared filesystem needed —
		// state is replicated over the existing mTLS gRPC channel.

		// ADR-0005 S5: the etcd fencing lease for SAFE automatic failover.
		// When etcd_endpoints is set, every path to HA leadership is
		// arbitrated by a lease in etcd (epoch-fenced write sinks, automatic
		// standby promotion on leader loss, self-fence on lease loss). Unset
		// = legacy manual-failover mode (ADR-0004). Read once at startup.
		EtcdEndpoints   string `yaml:"etcd_endpoints"`    // comma-separated (e.g. "https://etcd1:2379,https://etcd2:2379")
		EtcdCert        string `yaml:"etcd_cert_file"`    // client cert for etcd mTLS (optional)
		EtcdKey         string `yaml:"etcd_key_file"`     // client key for etcd mTLS (optional)
		EtcdCA          string `yaml:"etcd_ca_file"`      // CA cert for etcd server validation (optional)
		LeaseTTLSeconds int    `yaml:"lease_ttl_seconds"` // fencing lease TTL (default 10, minimum 3; failover latency ≈ TTL)
	} `yaml:"cluster"`

	// MCP configures the dedicated MCP (Model Context Protocol) Agent Security
	// Gateway listener (ADR-0024). DISABLED BY DEFAULT: with mcp.gateway.enabled
	// unset, NO listener binds, NO socket opens, NO goroutine starts, and the Secure
	// Web Gateway path is byte-identical. QUAL-1 supports ONLY the Gateway capability
	// in Observe posture — the listener parses/identifies/authenticates and records,
	// but performs NO upstream tool execution (no executor, broker, or upstream
	// client is composed). Management MCP has NO startup-activation config here and
	// cannot be activated by this block. Read once at startup (node-local,
	// startup-scoped — recorded GUI-parity deferral, same class as cluster/HA config).
	MCP struct {
		Gateway struct {
			Enabled     bool   `yaml:"enabled"`      // master switch; unset ⇒ disabled (default)
			BindAddress string `yaml:"bind_address"` // interface/IP to bind (e.g. "127.0.0.1"); wildcard rejected
			Port        int    `yaml:"port"`         // listener port (required when enabled)
			// ProtocolVersion, when set, must be in the frozen supported allowlist
			// (2025-11-25 primary / 2025-06-18 floor); empty ⇒ the primary baseline. An
			// unsupported/unknown value fails activation closed.
			ProtocolVersion string   `yaml:"protocol_version"`
			AllowedHosts    []string `yaml:"allowed_hosts"`   // Host/:authority allowlist (mandatory, non-empty when enabled)
			AllowedOrigins  []string `yaml:"allowed_origins"` // Origin allowlist (optional)
			RequireOrigin   bool     `yaml:"require_origin"`  // require an Origin header
			ConnectorMode   string   `yaml:"connector_mode"`  // only "local-client"/"" accepted (Model A); connector/dmz rejected
			// TLS material — file paths resolved at startup (never stored in the admin
			// API). A production listener requires a server cert+key; client-cert mode
			// "require" (the qualification posture) also requires a client-CA bundle.
			TLSCertFile    string `yaml:"tls_cert_file"`
			TLSKeyFile     string `yaml:"tls_key_file"`
			ClientCAFile   string `yaml:"client_ca_file"`
			ClientCertMode string `yaml:"client_cert_mode"` // "require" (default) | "request" | "none"
			// OAuth resource-server configuration.
			CanonicalResource string   `yaml:"canonical_resource"`  // exact expected token audience/resource id (required)
			TrustedIssuers    []string `yaml:"trusted_issuers"`     // accepted token issuer identifiers (>=1)
			AcceptedClientIDs []string `yaml:"accepted_client_ids"` // accepted OAuth client ids (>=1)
			RequiredScopes    []string `yaml:"required_scopes"`     // required scopes (>=1; no blanket)
			AllowedScopes     []string `yaml:"allowed_scopes"`      // additional permitted scopes (optional)
			SenderConstraint  string   `yaml:"sender_constraint"`   // "mtls" | "dpop" | "mtls-or-dpop" | "bearer" (fail-closed default: mtls)
			MinAssurance      string   `yaml:"min_assurance"`       // "low" | "medium" | "high" (default high)
			// TrustedJWKSFile is a static JWKS document (PUBLIC keys only) that seeds the
			// in-memory trusted-key resolver. authn performs no JWKS fetch, so keys are
			// operator-supplied trust anchors. Keys are registered under every trusted
			// issuer. Private-key material in the JWKS fails activation closed.
			TrustedJWKSFile string `yaml:"trusted_jwks_file"`
			ResourceName    string `yaml:"resource_name"` // optional public display label for the metadata document
			// QualificationInventoryFile is a static, node-local JSON document (QUAL-2)
			// describing exactly one Gateway qualification fleet: a dedicated tenant, its
			// registered servers (opaque id, endpoint reference, pinned verified identity,
			// credential-profile REFERENCE only — never raw credentials) and their known
			// tools. It is loaded ONCE at startup (no hot reload, no admin upload), seeded
			// atomically through the existing Registry/Catalog contracts, and shared as the
			// single source of truth by the Gateway runtime pipeline AND the read-only MCP
			// Servers/Tools Admin API. Absent ⇒ QUAL-1 behavior (empty registry/catalog).
			// A present-but-invalid file fails activation closed (nothing binds); it never
			// partially seeds and never enables MCP on its own (mcp.gateway.enabled still
			// gates the listener). No secret material may appear in this file.
			QualificationInventoryFile string `yaml:"qualification_inventory_file"`
			// QualificationPolicyFile is a static, node-local policy source document (QUAL-4)
			// in the EXISTING accepted Gateway policy format (schema_version 1, capability
			// "gateway", default_action DENY, rules[]). It is loaded ONCE at startup (no hot
			// reload, no admin upload, no CLI/env policy body), compiled through the EXISTING
			// policy compiler + limits, and published as the node-local ACTIVE Observe
			// evaluation snapshot into the SAME capability-local policy Store the read-only
			// Policy Admin API and simulator read (single source of truth). Absent ⇒ QUAL-3
			// behavior (no snapshot; decision telemetry stays pending-policy). A present-but-
			// invalid file fails activation closed (nothing binds; no partial snapshot). This
			// is a LOCAL qualification Observe snapshot — never fleet-published, never
			// Production-enforced; the policy is EVALUATED for evidence only and never
			// executes an upstream effect. No secret material may appear in this file.
			QualificationPolicyFile string `yaml:"qualification_policy_file"`
			// QualificationTelemetry (QUAL-3) composes the existing MCP durable-events
			// machinery into the Gateway Observe runtime: an encrypted, capability-isolated
			// event spool (KEK from a model-B secret.Provider file — never a raw key in
			// YAML/CLI/env), a durable node-local qualification archive exporter, restart-safe
			// export cursors, truthful telemetry health, and low-cardinality metrics.
			// DISABLED BY DEFAULT: absence preserves QUAL-2 behavior (no event manager, no
			// spool). An enabled-but-invalid block fails activation closed (nothing binds; no
			// partial manager/exporter; no plaintext or memory-only fallback). Observe-only:
			// no tool executes. This is a telemetry FOUNDATION — with Policy still absent only
			// the denial lane commits on live requests; decision telemetry stays pending-policy.
			QualificationTelemetry struct {
				Enabled bool   `yaml:"enabled"`  // master switch; unset ⇒ disabled (default)
				NodeID  string `yaml:"node_id"`  // stable node identity stamped into every event (required)
				DataDir string `yaml:"data_dir"` // canonical telemetry durable root (spool + cursors); required
				// KEKFile is the model-B key-at-rest file (secret.FileProvider): a random
				// 32-byte KEK auto-generated 0600 on first use, stable across restarts. The KEK
				// is NEVER in YAML/CLI/env and never derived from node id/password/config. A
				// wrong/unavailable KEK fails closed (the spool cannot decrypt). Required.
				KEKFile string `yaml:"kek_file"`
				Export  struct {
					Type       string `yaml:"type"`        // only "local-qualification-archive" (no network sink)
					Directory  string `yaml:"directory"`   // node-local archive root (required)
					BatchSize  int    `yaml:"batch_size"`  // max events per export batch (bounded; 0 ⇒ default)
					MaxRetries int    `yaml:"max_retries"` // export retry bound per batch (bounded; 0 ⇒ default)
					MaxBytes   int64  `yaml:"max_bytes"`   // archive total-size cap in bytes (bounded; 0 ⇒ default)
				} `yaml:"export"`
			} `yaml:"qualification_telemetry"`
		} `yaml:"gateway"`
	} `yaml:"mcp"`

	// SecurityScan configures the local security scanning stack:
	// ClamAV antivirus, YARA rule-based detection, and threat-intelligence
	// feed lookups — all running locally with no external API dependency.
	SecurityScan struct {
		// Enabled activates the security scanner subsystem.
		// Individual components (ClamAV, YARA, feeds) are only active when
		// their respective options are also set.
		Enabled bool `yaml:"enabled"`

		// ClamAVAddr is the address of the ClamAV daemon.
		// Formats: "unix:/var/run/clamav/clamd.sock"  or  "tcp:localhost:3310"
		// Leave empty to disable ClamAV scanning.
		ClamAVAddr string `yaml:"clamav_addr"`

		// YARARulesDir is the path to a directory containing *.yar / *.yara
		// rule files.  All files in the directory are loaded at startup.
		// Leave empty to disable YARA scanning.
		YARARulesDir string `yaml:"yara_rules_dir"`

		// ThreatFeedDB is the path to the JSON file used to persist threat
		// feed data across restarts.  The file is created automatically on
		// the first sync.  Leave empty to keep feed data in-memory only.
		ThreatFeedDB string `yaml:"threat_feed_db"`

		// SyncInterval is how often the threat feeds are re-downloaded.
		// Valid Go duration string, e.g. "6h", "12h", "24h".  Default: 6h.
		SyncInterval string `yaml:"sync_interval"`

		// CacheTTL is how long a scan result is cached by SHA-256 hash.
		// Valid Go duration string, e.g. "1h", "4h".  Default: 1h.
		CacheTTL string `yaml:"cache_ttl"`

		// CacheSize is the maximum number of hash entries in the scan cache.
		// Default: 10 000.
		CacheSize int `yaml:"cache_size"`

		// MaxScanMB is the maximum megabytes to buffer per HTTP response for
		// scanning.  Responses larger than this are forwarded unscanned.
		// Default: 5 (5 MiB).
		MaxScanMB int `yaml:"max_scan_mb"`

		// ScanSvcListen starts the scan microservice sidecar on this address.
		// When set, this process runs ClamAV/YARA/DPI as an HTTP service that
		// other proxy instances can call. Example: ":8484".
		ScanSvcListen string `yaml:"scan_svc_listen"`

		// ScanSvcURL is the URL of a remote scan microservice.
		// When set, the proxy delegates body scanning to this service instead of
		// running ClamAV/YARA/DPI in-process. Example: "http://scan-svc:8484".
		ScanSvcURL string `yaml:"scan_svc_url"`
	} `yaml:"security_scan"`

	// CDR configures integration with the Sluice Content Disarm &
	// Reconstruction engine. Sluice runs as a Docker sidecar and strips
	// active content (macros, JS, OLE) from files passing through the
	// proxy before they reach the user.
	//
	// Phase 1 (this ships): single-instance gRPC client + TOFU pinning
	// at enrollment. Pool, circuit breaker, and policy engine land later.
	CDR CDRConfig `yaml:"cdr"`
}

// CDRConfig holds the YAML-addressable surface for Sluice integration.
// Paired with `-cdr-*` CLI flags in main.go (full GUI parity comes in a
// later phase via an Integrations → CDR panel).
type CDRConfig struct {
	// Enabled turns the CDR stage on.  Default off — operators must opt in.
	Enabled bool `yaml:"enabled"`

	// Endpoint of the single Sluice instance Culvert talks to.  Format
	// "host:port", e.g. "sluice:8443" (docker-compose) or "127.0.0.1:8443".
	// Multiple endpoints + load balancing are Phase 2.
	Endpoint string `yaml:"endpoint"`

	// FailMode selects behaviour when Sluice is unreachable / returns ERROR.
	//   "open"   — pass the original file through + audit event + alert
	//   "closed" — return 503 + block page + alert
	// Default "open". Per-policy overrides come with the policy engine.
	FailMode string `yaml:"fail_mode"`

	// DefaultProfile is the name sent in SanitizeHeader when no policy rule
	// applies.  Must match a profile advertised by Sluice's Health response.
	// Use "default" (reserved name) unless you know you've added others.
	DefaultProfile string `yaml:"default_profile"`

	// DefaultMode is the Mode sent when no policy rule applies.
	//   "ENFORCE"             — strip threats and return sanitized bytes
	//   "REPORT_ONLY"         — detect only, deliver original bytes
	//   "BYPASS_WITH_REPORT"  — VIP carve-out: report threats, deliver original
	// Default "ENFORCE".
	DefaultMode string `yaml:"default_mode"`

	// TimeoutSec bounds a single Sanitize call.  Sluice's internal cap is
	// 30s; we default to 35 so our context expires after and we surface a
	// meaningful error.  Must be ≥ 30.
	TimeoutSec int `yaml:"timeout_sec"`

	// MaxFileSizeMB rejects files above this size client-side before any
	// bytes hit the wire.  Must match Sluice's application-level cap.
	MaxFileSizeMB int `yaml:"max_file_size_mb"`

	// ChunkSizeKB is the streaming payload per gRPC message.  Lower values
	// help with backpressure visibility; higher values reduce syscall rate.
	ChunkSizeKB int `yaml:"chunk_size_kb"`

	// ServerFingerprint is the TOFU-pinned SHA-256 of Sluice's server cert,
	// printed by `sluice token` on Sluice's first boot and entered during
	// enrollment.  Format: hex string, optional "sha256:" prefix.  Once an
	// enrollment has happened, this field keeps the identity pinned so a
	// stolen client cert still can't be used against a rogue Sluice.
	ServerFingerprint string `yaml:"server_fingerprint"`

	// Paths populated by the enrollment flow (or pre-provisioned for HA/
	// DR). When CertsDir is set, Culvert expects files:
	//   <CertsDir>/ca.pem
	//   <CertsDir>/client.pem
	//   <CertsDir>/client.key
	CertsDir string `yaml:"certs_dir"`
}

// CDRFailOpen reports whether fail-open is configured.  Any value other
// than the explicit string "closed" is treated as open — prefer safety-of-
// availability by default, admins opt into fail-closed.
func (c CDRConfig) CDRFailOpen() bool {
	return !strings.EqualFold(strings.TrimSpace(c.FailMode), "closed")
}

// validCDRFailMode reports whether fm is a recognized cdr.fail_mode /
// -cdr-fail-mode value: "" (unset — defaults to open), "open", or "closed".
// Shared by FileConfig.validateCDR (the config.yaml path, which fails the
// whole config load on an unrecognized value) and initCDR in main.go (the
// CLI-flag path). Without this shared gate, a typo in -cdr-fail-mode was
// stored verbatim and silently interpreted by CDRFailOpen as fail-OPEN (any
// value other than the exact string "closed" is open) — the opposite of
// what an operator hardening CDR to fail-closed intended, with no startup
// warning. The same typo in config.yaml already refused to start.
func validCDRFailMode(fm string) bool {
	return fm == "" || fm == "open" || fm == "closed"
}

// validIPFilterMode validates the "security.ip_filter_mode" / -ip-filter-mode
// value shared by the YAML (validateEnums) and CLI (loadFileConfigAndFlags,
// main.go) paths: "" (disabled), "allow" (allowlist), and "block" (blocklist)
// are the only accepted values — the same set IPFilter.Allowed (security.go)
// treats as meaningful. Any other value reaching IPFilter.SetMode is treated
// as corruption and DENIES ALL proxied traffic (fail closed) with no error at
// the time it is set — that fail-closed behavior exists for state that can be
// corrupted after the fact (a config-version rollback, a CP->DP snapshot), not
// as a substitute for validating operator input up front. Mirrors
// validCDRFailMode.
func validIPFilterMode(mode string) bool {
	return mode == "" || mode == "allow" || mode == "block"
}

// validSyslogFormat validates the "syslog_format" / -syslog-format value shared
// by the YAML (validateEnums) and CLI (initObservability, main.go) paths: ""
// (default, RFC 3164), "rfc3164" and "rfc5424" are the only accepted values —
// the same set POST /api/syslog accepts. internal/syslog frames RFC 5424 only
// for the exact string "rfc5424", so any other spelling would silently send
// RFC 3164 while reporting (and persisting) the misspelled format.
func validSyslogFormat(f string) bool {
	return f == "" || f == "rfc3164" || f == "rfc5424"
}

// validCDRServerFingerprint validates the "cdr.server_fingerprint" /
// -cdr-server-fingerprint value shared by the YAML (validateCDR) and CLI (initCDR,
// main.go) paths: empty (unset) is valid; otherwise it must decode to
// exactly a SHA-256-sized (32-byte / 64-hex-char) digest after stripping an
// optional "sha256:"/"SHA256:" prefix and colon separators — the same
// normalization buildCDRTLSConfig (cdr.go) applies at connect time. Returns
// "" when valid, else a message describing why (without the "cdr.xxx:" /
// "-cdr-server-fingerprint" field prefix, which each caller supplies itself).
func validCDRServerFingerprint(fp string) string {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return ""
	}
	fp = strings.TrimPrefix(fp, "sha256:")
	fp = strings.TrimPrefix(fp, "SHA256:")
	fp = strings.ReplaceAll(fp, ":", "")
	if len(fp) != 64 {
		return fmt.Sprintf("expected 64 hex chars (SHA-256), got %d", len(fp))
	}
	// Length alone isn't enough: a 64-character value that isn't valid hex
	// would otherwise sail through validation and only surface later as a
	// non-fatal CDR client-dial failure (loadCDR, cdr_startup.go) — CDR
	// silently never comes up (and, under the default fail-open FailMode,
	// content silently skips CDR sanitization) instead of a clear, immediate
	// startup error naming the bad field. buildCDRTLSConfig (cdr.go) enforces
	// the same hex requirement at connect time; this mirrors it here so the
	// failure is loud and immediate regardless of which path supplied it.
	if _, err := hex.DecodeString(fp); err != nil {
		return "expected 64 hex chars (SHA-256), got non-hex characters"
	}
	return ""
}

// validCDRTimeoutSec validates the "cdr.timeout_sec" / -cdr-timeout-sec value
// shared by the YAML (validateCDR) and CLI (initCDR, main.go) paths: 0
// (unset — defaults to cdrDefaultTimeout, cdr.go) is valid; otherwise it must
// be at least 30 (Sluice's own per-file processing cap — a shorter client
// deadline aborts before Sluice can finish scanning an ordinary file).
// Returns "" when valid, else a message describing why (without the
// "cdr.xxx:" / "-cdr-timeout-sec" field prefix, which each caller supplies
// itself).
func validCDRTimeoutSec(t int) string {
	if t != 0 && t < 30 {
		return fmt.Sprintf("must be >= 30 (Sluice's own cap), got %d", t)
	}
	return ""
}

func loadFileConfig(path string) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// A UTF-8 BOM (written by Windows editors) is not YAML content; left in
	// place it fuses with the first key and fails as an "unknown field".
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	dec := yaml.NewDecoder(bytes.NewReader(data), yaml.DisallowUnknownField())
	var fc FileConfig
	if err := dec.Decode(&fc); err != nil {
		// An empty, whitespace-only, or comment-only document is not
		// malformed YAML — it is the same "nothing configured" shape as
		// omitting -config entirely (goccy/go-yaml reports it as io.EOF
		// rather than populating fc). An operator who reserves the path
		// with `touch config.yaml`, or who copies the shipped template
		// with every line commented out, must still get a booting proxy
		// with all defaults — not a fatal "Cannot load config file" that
		// looks like a syntax error in a file that has no syntax at all.
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		// goccy/go-yaml ALSO reports io.EOF for a file whose settings
		// follow an empty leading document ("---\n---\nkey: v"): it never
		// reaches them. Treating that as "nothing configured" would boot
		// on defaults while the operator's file says otherwise, so the
		// tolerance holds only when no line carries a setting.
		if yamlCarriesSettings(data) {
			return nil, fmt.Errorf("parse %s: no YAML document could be read, but the file contains settings (remove the empty document before them, e.g. a duplicated \"---\")", path)
		}
	}
	if err := fc.validate(); err != nil {
		return nil, fmt.Errorf("validate %s: %w", path, err)
	}
	fc.reconcileDeprecatedDPIKeys()
	fc.reconcileDeprecatedRateLimitKey()
	return &fc, nil
}

// yamlCarriesSettings reports whether a config file has any line other than
// blank lines, comments, document markers ("---", "...") and directives
// ("%YAML"). It is the guard on loadFileConfig's empty-document tolerance.
func yamlCarriesSettings(data []byte) bool {
	for _, line := range strings.Split(string(data), "\n") {
		l := strings.TrimSpace(line)
		for _, marker := range []string{"---", "..."} {
			if l == marker || strings.HasPrefix(l, marker+" ") || strings.HasPrefix(l, marker+"\t") {
				l = strings.TrimSpace(l[len(marker):])
			}
		}
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "%") {
			continue
		}
		return true
	}
	return false
}

// reconcileDeprecatedRateLimitKey resolves the canonical rate_limit_rpm YAML
// key against the deprecated rate_limit alias it replaces (terminology
// governance T-29: the per-IP rate limit is named rate_limit_rpm on every
// other live surface — admin-settings persistence, the JSON API, the CP->DP
// wire, config-version diffs, and the culvert_rate_limit_rpm metric — and
// rate_limit was the lone YAML/CLI outlier). The canonical key wins whenever
// it is PRESENT, including an explicit "rate_limit_rpm: 0" — an operator
// migrating from the deprecated key while it is still nonzero must be able
// to disable rate limiting via the canonical key alone (PR #1504 review).
// Precedence is decided by pointer presence (nil vs. non-nil), not by
// whether the decoded value is nonzero — the same reasoning
// reconcileDeprecatedDPIKeys applies to dpi_patterns via slice presence. The
// deprecated key still works, unchanged, when the canonical key is absent;
// logDeprecatedRateLimitKey reports that case so operators can migrate on
// their own schedule. Downstream code keeps reading fc.Security.RateLimit
// unchanged — this is the single reconciliation point.
func (fc *FileConfig) reconcileDeprecatedRateLimitKey() {
	if fc.Security.RateLimitRPM != nil {
		fc.Security.RateLimit = *fc.Security.RateLimitRPM
	}
}

// usesDeprecatedRateLimitKey reports whether this (already reconciled)
// config takes its rate limit from the deprecated rate_limit key alone.
// Reconciliation leaves both fields untouched in exactly that case, so the
// answer is derivable afterwards and needs no extra state on FileConfig.
func (fc *FileConfig) usesDeprecatedRateLimitKey() bool {
	return fc.Security.RateLimitRPM == nil && fc.Security.RateLimit != 0
}

// logDeprecatedRateLimitKey writes the rate_limit deprecation notice through
// the application logger. It is NOT emitted from loadFileConfig: at startup
// that runs before setupLogger (logger is still nil), and on SIGHUP a direct
// stdout write would bypass the configured log destination and JSON format.
// Callers invoke it once the logger exists — initLogger at startup, the
// SIGHUP reload callback after a successful re-parse.
func (fc *FileConfig) logDeprecatedRateLimitKey() {
	if logger == nil || fc == nil || !fc.usesDeprecatedRateLimitKey() {
		return
	}
	logger.Printf("config: %q is deprecated, use %q instead", "rate_limit", "rate_limit_rpm")
}

// reconcileDeprecatedDPIKeys resolves the canonical dpi_file/dpi_patterns
// YAML keys against the deprecated content_scan_file/content_scan_patterns
// aliases they replace (terminology governance T-10: the DPI engine had two
// names split across config/API vs. GUI/logs/metrics). The canonical key
// wins when both are set; the deprecated key still works but logs a
// one-line startup notice so operators can migrate on their own schedule.
// Downstream code keeps reading ContentScanFile/ContentScanPatterns
// unchanged — this is the single reconciliation point.
func (fc *FileConfig) reconcileDeprecatedDPIKeys() {
	if fc.Proxy.DPIFile != "" {
		fc.Proxy.ContentScanFile = fc.Proxy.DPIFile
	} else if fc.Proxy.ContentScanFile != "" {
		fmt.Printf("[Culvert] config: %q is deprecated, use %q instead\n", "content_scan_file", "dpi_file")
	}
	// Use slice PRESENCE (nil vs. non-nil), not len, to decide precedence: an
	// explicitly-set empty canonical list (dpi_patterns: []) is present-but-empty
	// and must WIN — clearing/disabling the seed patterns — rather than falling
	// through to a stale legacy content_scan_patterns list. goccy/go-yaml yields
	// nil for an absent key and a non-nil empty slice for "dpi_patterns: []".
	if fc.Proxy.DPIPatterns != nil {
		fc.Proxy.ContentScanPatterns = fc.Proxy.DPIPatterns
	} else if len(fc.Proxy.ContentScanPatterns) > 0 {
		fmt.Printf("[Culvert] config: %q is deprecated, use %q instead\n", "content_scan_patterns", "dpi_patterns")
	}
}

// validate checks FileConfig fields for invalid values at startup. The
// per-domain checks are grouped into cohesive helpers (each returns its own
// error strings) so no single function carries the whole validation surface;
// validate() concatenates them in declaration order and joins with "; ".
func (fc *FileConfig) validate() error {
	var errs []string
	errs = append(errs, fc.validateEnums()...)
	errs = append(errs, fc.validateLimits()...)
	if err := validateSOCKS5BindAddress(fc.Proxy.SOCKS5Bind); err != nil {
		errs = append(errs, "proxy.socks5_bind: "+err.Error())
	}
	errs = append(errs, fc.validateCluster()...)
	errs = append(errs, fc.validateCDR()...)
	errs = append(errs, fc.validateSOCKS5PolicyMode()...)

	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// validateEnums checks the string-enum fields (default_action, ip_filter_mode,
// log_format, log_level, syslog_format).
func (fc *FileConfig) validateEnums() []string { //nolint:cyclop // flat switch-style validation; each branch is trivial
	var errs []string

	// default_action
	if da := fc.DefaultAction; da != "" && da != "allow" && da != "deny" {
		errs = append(errs, fmt.Sprintf("default_action: must be \"allow\" or \"deny\", got %q", da))
	}

	// ip_filter_mode
	if m := fc.Security.IPFilterMode; !validIPFilterMode(m) {
		errs = append(errs, fmt.Sprintf("security.ip_filter_mode: must be \"allow\" or \"block\", got %q", m))
	}

	// log_format
	if f := fc.LogFormat; f != "" && f != "text" && f != "json" {
		errs = append(errs, fmt.Sprintf("log_format: must be \"text\" or \"json\", got %q", f))
	}

	// log_level
	if l := fc.LogLevel; l != "" {
		upper := strings.ToUpper(l)
		if upper != "DEBUG" && upper != "INFO" && upper != "WARN" && upper != "WARNING" && upper != "ERROR" {
			errs = append(errs, fmt.Sprintf("log_level: must be DEBUG/INFO/WARN/ERROR, got %q", l))
		}
	}

	// syslog_format
	if f := fc.SyslogFormat; !validSyslogFormat(f) {
		errs = append(errs, fmt.Sprintf("syslog_format: must be \"rfc3164\" or \"rfc5424\", got %q", f))
	}

	return errs
}

// validateLimits checks the numeric range fields (session_timeout_hours, port
// ranges, max_conns_per_ip, rate_limit).
func (fc *FileConfig) validateLimits() []string {
	var errs []string

	// session_timeout_hours
	if h := fc.SessionTimeoutHours; h != 0 && (h < 1 || h > 168) {
		errs = append(errs, fmt.Sprintf("session_timeout_hours: must be 1–168, got %d", h))
	}

	// port ranges
	if p := fc.Proxy.Port; p != 0 && (p < 1 || p > 65535) {
		errs = append(errs, fmt.Sprintf("proxy.port: must be 1–65535, got %d", p))
	}
	if p := fc.Proxy.UIPort; p != 0 && (p < 1 || p > 65535) {
		errs = append(errs, fmt.Sprintf("proxy.ui_port: must be 1–65535, got %d", p))
	}
	if p := fc.Proxy.SOCKS5Port; p != 0 && (p < 1 || p > 65535) {
		errs = append(errs, fmt.Sprintf("proxy.socks5_port: must be 1–65535, got %d", p))
	}

	// NOTE: port-collision checking deliberately does NOT live here. This
	// validate() runs on the raw FileConfig fields BEFORE CLI-flag overrides
	// and firstNonZero defaults are resolved (loadFileConfigAndFlags, in
	// main.go), so a raw-field check would both reject configs a CLI
	// override later makes non-colliding, and miss collisions created by an
	// unset field silently taking its default (e.g. ui_port explicitly 8080
	// with port omitted, which defaults to 8080 too). See
	// validatePortCollisions in main.go, which runs on the resolved values.

	// max_conns_per_ip
	if n := fc.Security.MaxConnsPerIP; n < 0 {
		errs = append(errs, fmt.Sprintf("security.max_conns_per_ip: must be >= 0, got %d", n))
	}

	// rate_limit (deprecated alias) / rate_limit_rpm (canonical)
	if n := fc.Security.RateLimit; n < 0 {
		errs = append(errs, fmt.Sprintf("security.rate_limit: must be >= 0, got %d", n))
	}
	if n := fc.Security.RateLimitRPM; n != nil && *n < 0 {
		errs = append(errs, fmt.Sprintf("security.rate_limit_rpm: must be >= 0, got %d", *n))
	}

	return errs
}

// validateCluster checks cluster.role, its grpc_addr requirement, and the
// cert/key/ca path-traversal guard.
func (fc *FileConfig) validateCluster() []string {
	var errs []string

	// cluster.role
	if r := fc.Cluster.Role; r != "" && r != "control-plane" {
		errs = append(errs, fmt.Sprintf("cluster.role: must be \"control-plane\" or empty, got %q", r))
	}
	if fc.Cluster.Role == "control-plane" && strings.TrimSpace(fc.Cluster.GRPCAddr) == "" {
		errs = append(errs, "cluster.grpc_addr is required when cluster.role is \"control-plane\"")
	}
	// Validate cert/key/ca paths don't contain path traversal.
	for _, p := range []struct{ name, val string }{
		{"cluster.cert_file", fc.Cluster.CertFile},
		{"cluster.key_file", fc.Cluster.KeyFile},
		{"cluster.ca_file", fc.Cluster.CAFile},
	} {
		if p.val != "" && strings.Contains(p.val, "..") {
			errs = append(errs, fmt.Sprintf("%s: must not contain path traversal (..)", p.name))
		}
	}

	return errs
}

// validateCDR checks the CDR block (only when cdr.enabled is true).
func (fc *FileConfig) validateCDR() []string { //nolint:cyclop // flat switch-style validation; each branch is trivial
	if !fc.CDR.Enabled {
		return nil
	}

	var errs []string
	if fc.CDR.Endpoint == "" {
		errs = append(errs, "cdr.endpoint is required when cdr.enabled is true")
	}
	if fm := fc.CDR.FailMode; !validCDRFailMode(fm) {
		errs = append(errs, fmt.Sprintf("cdr.fail_mode: must be \"open\" or \"closed\", got %q", fm))
	}
	if m := fc.CDR.DefaultMode; m != "" && m != "ENFORCE" && m != "REPORT_ONLY" && m != "BYPASS_WITH_REPORT" {
		errs = append(errs, fmt.Sprintf("cdr.default_mode: must be ENFORCE | REPORT_ONLY | BYPASS_WITH_REPORT, got %q", m))
	}
	if msg := validCDRTimeoutSec(fc.CDR.TimeoutSec); msg != "" {
		errs = append(errs, "cdr.timeout_sec: "+msg)
	}
	if s := fc.CDR.MaxFileSizeMB; s < 0 {
		errs = append(errs, fmt.Sprintf("cdr.max_file_size_mb: must be >= 0, got %d", s))
	}
	if s := fc.CDR.ChunkSizeKB; s != 0 && (s < 16 || s > 3072) {
		// 3072 KB = 3 MiB, a safe ceiling under the 4 MiB gRPC frame cap.
		errs = append(errs, fmt.Sprintf("cdr.chunk_size_kb: must be 16–3072, got %d", s))
	}
	if msg := validCDRServerFingerprint(fc.CDR.ServerFingerprint); msg != "" {
		errs = append(errs, "cdr.server_fingerprint: "+msg)
	}
	if p := fc.CDR.CertsDir; p != "" && strings.Contains(p, "..") {
		errs = append(errs, "cdr.certs_dir: must not contain path traversal (..)")
	}

	return errs
}
