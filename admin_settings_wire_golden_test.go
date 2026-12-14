package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/upstream"
)

// adminSettingsWireGolden is the committed json.Marshal form of
// goldenAdminSettings: admin_settings.json's wire form with every field set.
// Regenerate (only for a deliberate wire change, which is a compatibility
// change for every data directory) with CULVERT_ADMIN_SETTINGS_GOLDEN_WRITE=1.
var adminSettingsWireGolden = filepath.Join("testdata", "admin_settings_wire_golden.json")

// goldenAdminSettings sets every serialized field of AdminSettings, and of
// every type it holds, to a non-zero value, so the golden bytes carry each
// JSON name. requireEverySerializedFieldSet enforces that, so a field added
// later without a value here fails the test instead of escaping it.
func goldenAdminSettings() AdminSettings {
	return AdminSettings{
		DefaultAction:         "deny",
		RequireCommit:         true,
		IPFilterMode:          "allowlist",
		IPFilterList:          []string{"10.0.0.0/8", "192.0.2.7"},
		RateLimitRPM:          600,
		RateLimitExemptions:   []string{"198.51.100.0/24"},
		ConnLimitMaxPerIP:     64,
		ConnLimitEnabled:      true,
		RewriteRules:          []RewriteRule{goldenRewriteRule(1)},
		RewriteRulesSaved:     true,
		RewriteSeedIdentities: []RewriteRule{goldenRewriteRule(2)},
		BlockPageHTML:         "<html>blocked</html>",
		SyslogAddr:            "udp://syslog.example:514",
		SyslogFormat:          "rfc5424",
		OTLPEndpoint:          "https://otlp.example:4318",
		OTLPHeaders:           map[string]string{"x-golden-header": "golden-header-value"},
		MetricsToken:          "golden-metrics-token",
		LogLevel:              "debug",
		TrafficPseudonymKey:   bytes.Repeat([]byte{0x5a}, 32),
		TrafficPseudonymKeyID: "kid-golden-1",
		TrafficKeyRotationSeq: 3,
		TrafficKeyRotationReceipts: []trafficRotationReceipt{{
			OpID: "op-golden-1", KeyID: "kid-golden-1", Seq: 3, TS: "2026-12-14T10:00:00Z",
		}},
		LogRetentionSaved:      true,
		LogRetentionDays:       30,
		LogRetentionMaxGB:      12.5,
		LogStoreEnabledSaved:   true,
		LogStoreEnabled:        true,
		LogCriticalDiskPct:     95,
		LegacyLDAPRetired:      true,
		SessionTimeoutHours:    8,
		UIAllowIPs:             []string{"203.0.113.0/24"},
		BaseURL:                "https://culvert.example",
		UISANs:                 []string{"culvert.example"},
		TrustForwardedHeaders:  true,
		TrustedProxyCIDRs:      []string{"172.16.0.0/12"},
		TrustedProxyCIDRsSaved: true,
		BlocklistFeedsSaved:    true,
		BlocklistFeeds:         []BlocklistFeedSetting{{URL: "https://feeds.example/block.txt", Interval: "24h"}},
		BlocklistFeedURL:       "https://feeds.example/legacy.txt",
		BlocklistFeedInterval:  "12h",
		SaaSFeedURL:            "https://saas.example/feed.json",
		SaaSFeedManaged:        true,
		SaaSFeedEnabled:        true,
		SaaSFeedProtocol:       "https",
		SaaSFeedRefreshSeconds: 3600,
		SaaSStoreSchemaVersion: 2,
		UpstreamProxiesSaved:   true,
		UpstreamProxies:        []UpstreamEntry{{URL: "http://legacy-upstream.example:3128"}},
		UpstreamProxiesV2: &upstream.Document{Schema: 2, Revision: 7, Entries: []upstream.ManagedEntry{{
			ID: "up-golden-1", Scheme: "http", Host: "upstream.example", Port: 3128, Username: "golden-user",
			Revision: 4, Source: "admin",
			Credential: &upstream.Sealed{
				EntryID: "up-golden-1", AuthorityHash: "golden-authority-hash", Ciphertext: "Z29sZGVuLWNpcGhlcnRleHQ=",
				KeyID: "golden-key", SetAt: "2026-12-14T10:00:00Z", SetBy: "admin@golden",
			},
			RequiresReplacement: true, CreatedAt: "2026-12-01T10:00:00Z", UpdatedAt: "2026-12-14T10:00:00Z",
		}}},
		AdminSettingsSchema: 2,
		UpstreamPreparedDowngrade: &upstreamDowngradeMarker{
			At: "2026-12-14T10:00:00Z", TargetSchema: 1, FromSchema: 2, Credentials: 1,
		},
		YARASettingsSaved:                     true,
		YARAEnabled:                           true,
		YARATimeoutSecs:                       5,
		YARAMaxInflight:                       8,
		YARAOnTimeout:                         "block",
		YARAOnSaturation:                      "block",
		YARAAlertDegraded:                     true,
		ScanDecompressRatioLimit:              100,
		AutoExcludeTunablesSaved:              true,
		AutoExcludeConfirmN:                   3,
		AutoExcludeTTLSecs:                    3600,
		AutoExcludePinnedTTLSecs:              86400,
		AutoExcludeWindowSecs:                 600,
		AutoExcludeMaxEntries:                 500,
		DecryptionRedactHosts:                 true,
		SupportRetentionSaved:                 true,
		SupportRetentionKeep:                  10,
		SupportRetentionMaxAgeDays:            14,
		PolicyLearningSaved:                   true,
		PolicyLearningEnabled:                 true,
		PolicyLearningRecommendableCategories: []string{"news", "sports"},
	}
}

func goldenRewriteRule(id int) RewriteRule {
	return RewriteRule{
		ID: id, StableID: "rw-golden-" + string(rune('0'+id)), Host: "rewrite.example",
		ReqSet: map[string]string{"X-Req-Set": "1"}, ReqAdd: map[string]string{"X-Req-Add": "2"}, ReqRemove: []string{"X-Req-Remove"},
		RespSet: map[string]string{"X-Resp-Set": "3"}, RespAdd: map[string]string{"X-Resp-Add": "4"}, RespRemove: []string{"X-Resp-Remove"},
	}
}

// unsetSerializedFields returns the path of every serialized value under v
// that is zero: an exported struct field without a `json:"-"` tag, a slice
// or map with no element, a nil pointer, or a zero scalar, recursively.
func unsetSerializedFields(v reflect.Value, path string) []string {
	if v.IsZero() {
		return []string{path}
	}
	var out []string
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		out = append(out, unsetSerializedFields(v.Elem(), path)...)
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if !f.IsExported() || name == "-" {
				continue
			}
			out = append(out, unsetSerializedFields(v.Field(i), path+"."+f.Name)...)
		}
	case reflect.Slice, reflect.Array:
		if v.Len() == 0 {
			return []string{path}
		}
		for i := range v.Len() {
			out = append(out, unsetSerializedFields(v.Index(i), path+"[]")...)
		}
	case reflect.Map:
		if v.Len() == 0 {
			return []string{path}
		}
		for _, k := range v.MapKeys() {
			out = append(out, unsetSerializedFields(v.MapIndex(k), path+"{}")...)
		}
	}
	return out
}

func requireEverySerializedFieldSet(t *testing.T, what string, v any) {
	t.Helper()
	if unset := unsetSerializedFields(reflect.ValueOf(v), reflect.TypeOf(v).Name()); len(unset) != 0 {
		t.Fatalf("%s leaves serialized fields zero, so the golden bytes do not carry them: %v", what, unset)
	}
}

// TestAdminSettingsWire_GoldenFixture pins admin_settings.json's wire form:
// the fully populated value marshals to the committed bytes, and those bytes
// decode back into a value with every field set that re-encodes to the same
// bytes. A renamed JSON name, a dropped or added field, or a changed field
// type changes these bytes.
func TestAdminSettingsWire_GoldenFixture(t *testing.T) {
	golden := goldenAdminSettings()
	requireEverySerializedFieldSet(t, "goldenAdminSettings", golden)
	b, err := json.Marshal(golden)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("CULVERT_ADMIN_SETTINGS_GOLDEN_WRITE") == "1" {
		if err := os.WriteFile(adminSettingsWireGolden, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(adminSettingsWireGolden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Fatalf("the wire form of a fully populated AdminSettings changed:\n got %s\nwant %s", b, want)
	}
	var decoded AdminSettings
	if err := json.Unmarshal(want, &decoded); err != nil {
		t.Fatalf("decode the golden bytes: %v", err)
	}
	requireEverySerializedFieldSet(t, "the decoded golden bytes", decoded)
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, want) {
		t.Fatalf("the golden bytes do not round-trip:\n got %s\nwant %s", again, want)
	}
}

// Negative control: the coverage walker reports a zero field at any depth,
// an empty collection and a nil pointer, and ignores unexported and
// `json:"-"` fields.
func TestAdminSettingsWire_CoverageWalkerFindsUnsetFields(t *testing.T) {
	g := goldenAdminSettings()
	g.UpstreamProxiesV2.Entries[0].Credential.SetBy = ""
	g.BlocklistFeeds[0].Interval = ""
	g.TrafficKeyRotationReceipts[0].TS = ""
	g.OTLPHeaders = map[string]string{}
	g.UpstreamPreparedDowngrade = nil
	g.LogRetentionSaved = false
	got := strings.Join(unsetSerializedFields(reflect.ValueOf(g), "AdminSettings"), " ")
	for _, want := range []string{
		"AdminSettings.UpstreamProxiesV2.Entries[].Credential.SetBy",
		"AdminSettings.BlocklistFeeds[].Interval",
		"AdminSettings.TrafficKeyRotationReceipts[].TS",
		"AdminSettings.OTLPHeaders",
		"AdminSettings.UpstreamPreparedDowngrade",
		"AdminSettings.LogRetentionSaved",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("walker missed %s (reported %q)", want, got)
		}
	}
	type hidden struct {
		Shown  int `json:"shown"`
		Hidden int `json:"-"`
		inner  int
	}
	h := hidden{Shown: 1}
	_ = h.inner
	if got := unsetSerializedFields(reflect.ValueOf(h), "hidden"); len(got) != 0 {
		t.Fatalf("walker reported unserialized fields: %v", got)
	}
}
