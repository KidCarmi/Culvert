package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/adminsettings"
	"github.com/KidCarmi/Culvert/internal/upstream"
)

// The differential proof that moving AdminSettings into internal/adminsettings
// changed nothing LoadAdminSettings decodes. preMoveDecode is a frozen copy
// of the decode as it stood on main before the move: the struct's field list
// copied verbatim from admin_settings.go at 6f9f7dcd2 (the last main
// before the move, where a decode of the golden fixture into the unmoved type
// re-marshals to the same bytes), with the three moved
// builtin-only types frozen beside it. The types are declared inside the
// function under their original names, so encoding/json reports them as
// main.AdminSettings, main.trafficRotationReceipt and so on, exactly as main
// did. Field types owned by other packages (rewrite rules, upstream entries
// and the v2 document) did not move and are used as they are.

// adminSettingsGolden is the golden fixture generated on main before the move.
var adminSettingsGolden = filepath.Join("internal", "adminsettings", "testdata", "wire_golden.json")

func preMoveDecode(data []byte) ([]byte, error) {
	type BlocklistFeedSetting struct {
		URL      string `json:"url"`
		Interval string `json:"interval,omitempty"`
	}
	type upstreamDowngradeMarker struct {
		At           string `json:"at"`
		TargetSchema int    `json:"target_schema"`
		FromSchema   int    `json:"from_schema"`
		Credentials  int    `json:"credentials"`
	}
	type trafficRotationReceipt struct {
		OpID  string `json:"op_id"`
		KeyID string `json:"key_id"`
		Seq   int64  `json:"seq"`
		TS    string `json:"ts,omitempty"`
	}
	type AdminSettings struct {
		DefaultAction                         string                   `json:"default_action,omitempty"`
		RequireCommit                         bool                     `json:"require_commit"`
		IPFilterMode                          string                   `json:"ip_filter_mode,omitempty"`
		IPFilterList                          []string                 `json:"ip_filter_list,omitempty"`
		RateLimitRPM                          int                      `json:"rate_limit_rpm"`
		RateLimitExemptions                   []string                 `json:"rate_limit_exemptions,omitempty"`
		ConnLimitMaxPerIP                     int                      `json:"conn_limit_max_per_ip"`
		ConnLimitEnabled                      bool                     `json:"conn_limit_enabled"`
		RateLimitSaved                        bool                     `json:"rate_limit_saved"`
		IPFilterSaved                         bool                     `json:"ip_filter_saved"`
		ConnLimitSaved                        bool                     `json:"conn_limit_saved"`
		RewriteRules                          []RewriteRule            `json:"rewrite_rules"`
		RewriteRulesSaved                     bool                     `json:"rewrite_rules_saved"`
		RewriteSeedIdentities                 []RewriteRule            `json:"rewrite_seed_identities,omitempty"`
		BlockPageHTML                         string                   `json:"block_page_html,omitempty"`
		SyslogAddr                            string                   `json:"syslog_addr,omitempty"`
		SyslogFormat                          string                   `json:"syslog_format,omitempty"`
		OTLPEndpoint                          string                   `json:"otlp_endpoint,omitempty"`
		OTLPHeaders                           map[string]string        `json:"otlp_headers,omitempty"`
		MetricsToken                          string                   `json:"metrics_token,omitempty"`
		LogLevel                              string                   `json:"log_level,omitempty"`
		OTLPSaved                             bool                     `json:"otlp_saved"`
		MetricsTokenSaved                     bool                     `json:"metrics_token_saved"`
		TrafficPseudonymKey                   []byte                   `json:"traffic_pseudonym_key,omitempty"`
		TrafficPseudonymKeyID                 string                   `json:"traffic_pseudonym_key_id,omitempty"`
		TrafficKeyRotationSeq                 int64                    `json:"traffic_key_rotation_seq,omitempty"`
		TrafficKeyRotationReceipts            []trafficRotationReceipt `json:"traffic_key_rotation_receipts,omitempty"`
		LogRetentionSaved                     bool                     `json:"log_retention_saved"`
		LogRetentionDays                      int                      `json:"log_retention_days,omitempty"`
		LogRetentionMaxGB                     float64                  `json:"log_retention_max_gb,omitempty"`
		LogStoreEnabledSaved                  bool                     `json:"log_store_enabled_saved"`
		LogStoreEnabled                       bool                     `json:"log_store_enabled"`
		LogCriticalDiskPct                    int                      `json:"log_critical_disk_pct,omitempty"`
		LegacyLDAPRetired                     bool                     `json:"legacy_ldap_retired"`
		SessionTimeoutHours                   int                      `json:"session_timeout_hours,omitempty"`
		UIAllowIPs                            []string                 `json:"ui_allow_ips,omitempty"`
		BaseURL                               string                   `json:"base_url,omitempty"`
		UISANs                                []string                 `json:"ui_sans,omitempty"`
		TrustForwardedHeaders                 bool                     `json:"trust_forwarded_headers"`
		TrustedProxyCIDRs                     []string                 `json:"trusted_proxy_cidrs,omitempty"`
		TrustedProxyCIDRsSaved                bool                     `json:"trusted_proxy_cidrs_saved"`
		NetworkSettingsSaved                  bool                     `json:"network_settings_saved"`
		UISANsSaved                           bool                     `json:"ui_sans_saved"`
		UIAllowIPsSaved                       bool                     `json:"ui_allow_ips_saved"`
		BlocklistFeedsSaved                   bool                     `json:"blocklist_feeds_saved"`
		BlocklistFeeds                        []BlocklistFeedSetting   `json:"blocklist_feeds,omitempty"`
		BlocklistFeedURL                      string                   `json:"blocklist_feed_url,omitempty"`
		BlocklistFeedInterval                 string                   `json:"blocklist_feed_interval,omitempty"`
		SaaSFeedURL                           string                   `json:"saas_feed_url,omitempty"`
		SaaSFeedManaged                       bool                     `json:"saas_feed_managed"`
		SaaSFeedEnabled                       bool                     `json:"saas_feed_enabled"`
		SaaSFeedProtocol                      string                   `json:"saas_feed_protocol,omitempty"`
		SaaSFeedRefreshSeconds                int64                    `json:"saas_feed_refresh_seconds,omitempty"`
		SaaSStoreSchemaVersion                int                      `json:"saas_store_schema_version,omitempty"`
		UpstreamProxiesSaved                  bool                     `json:"upstream_proxies_saved"`
		UpstreamProxies                       []UpstreamEntry          `json:"upstream_proxies,omitempty"`
		UpstreamProxiesV2                     *upstream.Document       `json:"upstream_proxies_v2,omitempty"`
		AdminSettingsSchema                   int                      `json:"admin_settings_schema,omitempty"`
		UpstreamPreparedDowngrade             *upstreamDowngradeMarker `json:"upstream_prepared_downgrade,omitempty"`
		YARASettingsSaved                     bool                     `json:"yara_settings_saved"`
		YARAEnabled                           bool                     `json:"yara_enabled"`
		YARATimeoutSecs                       int64                    `json:"yara_timeout_secs,omitempty"`
		YARAMaxInflight                       int64                    `json:"yara_max_inflight,omitempty"`
		YARAOnTimeout                         string                   `json:"yara_on_timeout,omitempty"`
		YARAOnSaturation                      string                   `json:"yara_on_saturation,omitempty"`
		YARAAlertDegraded                     bool                     `json:"yara_alert_degraded"`
		ScanDecompressRatioLimit              int64                    `json:"scan_decompress_ratio_limit,omitempty"`
		AutoExcludeTunablesSaved              bool                     `json:"autoexclude_tunables_saved"`
		AutoExcludeConfirmN                   int                      `json:"autoexclude_confirm_n,omitempty"`
		AutoExcludeTTLSecs                    int                      `json:"autoexclude_ttl_secs,omitempty"`
		AutoExcludePinnedTTLSecs              int                      `json:"autoexclude_pinned_ttl_secs,omitempty"`
		AutoExcludeWindowSecs                 int                      `json:"autoexclude_window_secs,omitempty"`
		AutoExcludeMaxEntries                 int                      `json:"autoexclude_max_entries,omitempty"`
		DecryptionRedactHosts                 bool                     `json:"decryption_redact_hosts,omitempty"`
		SupportRetentionSaved                 bool                     `json:"support_retention_saved"`
		SupportRetentionKeep                  int                      `json:"support_retention_keep,omitempty"`
		SupportRetentionMaxAgeDays            int                      `json:"support_retention_max_age_days,omitempty"`
		PolicyLearningSaved                   bool                     `json:"policy_learning_saved"`
		PolicyLearningEnabled                 bool                     `json:"policy_learning_enabled"`
		PolicyLearningRecommendableCategories []string                 `json:"policy_learning_recommendable_categories"`
		// Added after the move, with the same names and types in both
		// decodes: the fixture now carries them, and a field only the moved
		// type knew would read as a difference the move did not make.
		ThreatFeedURLhausOff     bool   `json:"threat_feed_urlhaus_off,omitempty"`
		ThreatFeedOpenPhishOff   bool   `json:"threat_feed_openphish_off,omitempty"`
		ThreatFeedURLhausAuthKey string `json:"threat_feed_urlhaus_auth_key,omitempty"`
		ThreatFeedChoiceUnknown  bool   `json:"threat_feed_choice_unknown,omitempty"`
	}
	var s AdminSettings
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return json.Marshal(s)
}

// movedDecode is the decode LoadAdminSettings runs now.
func movedDecode(data []byte) ([]byte, error) {
	s, err := adminsettings.Decode(data)
	if err != nil {
		return nil, err
	}
	return json.Marshal(s)
}

// movedTypeNames maps each pre-move type name in an encoding/json error text
// to its name after the move. These are the only texts that can differ: an
// *json.UnmarshalTypeError names the top-level struct ("Go struct field
// AdminSettings.<path>", now "Settings.<path>") and the Go type of a value
// of a moved type ("[]main.trafficRotationReceipt"). The cause class and
// the error type are unchanged.
var movedTypeNames = strings.NewReplacer(
	"main.AdminSettings", "adminsettings.Settings",
	"main.BlocklistFeedSetting", "adminsettings.BlocklistFeedSetting",
	"main.upstreamDowngradeMarker", "adminsettings.UpstreamDowngradeMarker",
	"main.trafficRotationReceipt", "adminsettings.TrafficRotationReceipt",
	"Go struct field AdminSettings.", "Go struct field Settings.",
)

// adminSettingsDecodeCorpus is the golden fixture, hand-picked shapes
// (legacy, non-canonical, unknown and case-folded names, duplicates, nulls,
// malformed input), and for every top-level name of the golden fixture: the
// name removed, and its value replaced by null, a string, a number, a bool,
// an array and an object.
func adminSettingsDecodeCorpus(t *testing.T) map[string][]byte {
	t.Helper()
	golden, err := os.ReadFile(adminSettingsGolden)
	if err != nil {
		t.Fatal(err)
	}
	corpus := map[string][]byte{"golden": golden}
	for name, in := range map[string]string{
		"empty object":       `{}`,
		"null":               `null`,
		"non-canonical":      `{"default_action":"Allow"}`,
		"legacy feed":        `{"blocklist_feed_url":"https://feeds.example/x.txt","blocklist_feed_interval":"24h"}`,
		"rewrite sentinel":   `{"rewrite_rules_saved":true}`,
		"unknown field":      `{"unknown_field":{"a":1},"rate_limit_rpm":5}`,
		"case-folded names":  `{"DEFAULT_ACTION":"deny","Rate_Limit_RPM":7,"Upstream_Proxies_V2":{"schema":2}}`,
		"duplicate names":    `{"log_level":"info","log_level":"debug"}`,
		"explicit nulls":     `{"rewrite_rules":null,"upstream_proxies_v2":null,"otlp_headers":null,"upstream_prepared_downgrade":null}`,
		"empty collections":  `{"rewrite_rules":[],"ip_filter_list":[],"otlp_headers":{},"blocklist_feeds":[]}`,
		"upstream both":      `{"upstream_proxies_saved":true,"upstream_proxies":[{"url":"http://parent-a.test:3128"}],"upstream_proxies_v2":{"schema":2,"revision":1,"entries":[{"id":"e1","scheme":"http","host":"parent-a.test","port":3128,"revision":1,"source":"managed"}]},"admin_settings_schema":2}`,
		"bad base64 key":     `{"traffic_pseudonym_key":"not base64!"}`,
		"float into int":     `{"rate_limit_rpm":1.5}`,
		"nested bad type":    `{"traffic_key_rotation_receipts":[{"seq":"3"}]}`,
		"marker bad type":    `{"upstream_prepared_downgrade":{"credentials":"1"}}`,
		"feed bad type":      `{"blocklist_feeds":[{"url":7}]}`,
		"syntax error":       `{"default_action":`,
		"trailing data":      `{} {}`,
		"empty input":        ``,
		"array at top level": `[]`,
	} {
		corpus[name] = []byte(in)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(golden, &top); err != nil {
		t.Fatal(err)
	}
	for key := range top {
		without := make(map[string]json.RawMessage, len(top))
		for k, v := range top {
			if k != key {
				without[k] = v
			}
		}
		b, err := json.Marshal(without)
		if err != nil {
			t.Fatal(err)
		}
		corpus[key+" removed"] = b
		for label, v := range map[string]string{"null": `null`, "string": `"x"`, "number": `1`, "bool": `true`, "array": `[]`, "object": `{}`} {
			with := map[string]json.RawMessage{}
			for k, old := range top {
				with[k] = old
			}
			with[key] = json.RawMessage(v)
			b, err := json.Marshal(with)
			if err != nil {
				t.Fatal(err)
			}
			corpus[key+" as "+label] = b
		}
	}
	return corpus
}

// TestAdminSettingsDecode_MatchesThePreMoveDecode decodes every corpus input
// with the frozen pre-move decode and with adminsettings.Decode. Accepted
// inputs must re-encode to the same bytes. Refused inputs must fail with the
// same error type, the same corrupt-file cause class LoadAdminSettings
// records (stateCorruptionCauseClass), and the same text once the moved type
// names are mapped: the only difference is the type names encoding/json
// prints, which is logged.
func TestAdminSettingsDecode_MatchesThePreMoveDecode(t *testing.T) {
	corpus := adminSettingsDecodeCorpus(t)
	if len(corpus) < 400 {
		t.Fatalf("corpus has %d inputs, want every top-level name varied (>= 400)", len(corpus))
	}
	accepted, refused, renamed := 0, 0, 0
	for name, in := range corpus {
		old, oldErr := preMoveDecode(in)
		got, newErr := movedDecode(in)
		switch {
		case oldErr == nil && newErr == nil:
			accepted++
			if !bytes.Equal(old, got) {
				t.Errorf("%s: decodes differently:\n pre-move %s\n moved    %s", name, old, got)
			}
		case oldErr != nil && newErr != nil:
			refused++
			if reflect.TypeOf(oldErr) != reflect.TypeOf(newErr) {
				t.Errorf("%s: error type %T, pre-move %T", name, newErr, oldErr)
			}
			if a, b := stateCorruptionCauseClass(oldErr), stateCorruptionCauseClass(newErr); a != b {
				t.Errorf("%s: corrupt-file cause class %q, pre-move %q", name, b, a)
			}
			if movedTypeNames.Replace(oldErr.Error()) != newErr.Error() {
				t.Errorf("%s: error text %q, pre-move %q", name, newErr, oldErr)
			}
			if oldErr.Error() != newErr.Error() {
				renamed++
				if name == "float into int" || name == "nested bad type" {
					t.Logf("%s: type names in the error text: pre-move %q, moved %q", name, oldErr, newErr)
				}
			}
		default:
			t.Errorf("%s: pre-move error %v, moved error %v: one accepts what the other refuses", name, oldErr, newErr)
		}
	}
	t.Logf("%d inputs: %d accepted identically, %d refused identically (%d with only the moved type names differing)", len(corpus), accepted, refused, renamed)
	if accepted == 0 || refused == 0 {
		t.Fatalf("vacuous corpus: %d accepted, %d refused", accepted, refused)
	}
}

// Negative control: the differential sees a decode that differs. A pre-move
// decode with one JSON name renamed accepts the same golden bytes but
// re-encodes them differently, and the type-name mapping does not hide a
// changed error type.
func TestAdminSettingsDecode_DifferentialDetectsADifference(t *testing.T) {
	golden, err := os.ReadFile(adminSettingsGolden)
	if err != nil {
		t.Fatal(err)
	}
	type renamed struct {
		DefaultAction string             `json:"default_actionX,omitempty"`
		Upstream      *upstream.Document `json:"upstream_proxies_v2,omitempty"`
	}
	var r renamed
	if err := json.Unmarshal(golden, &r); err != nil {
		t.Fatal(err)
	}
	mutant, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := movedDecode(golden)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(mutant, got) {
		t.Fatal("a decode with a renamed JSON name re-encoded identically: the byte comparison is vacuous")
	}
	var syn *json.SyntaxError
	_, synErr := movedDecode([]byte(`{`))
	_, typErr := movedDecode([]byte(`{"rate_limit_rpm":"x"}`))
	if !errors.As(synErr, &syn) || reflect.TypeOf(synErr) == reflect.TypeOf(typErr) ||
		stateCorruptionCauseClass(synErr) == stateCorruptionCauseClass(typErr) {
		t.Fatalf("error-type and cause-class comparisons cannot tell a syntax error (%T) from a type error (%T)", synErr, typErr)
	}
}
