package adminsettings

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/rewrite"
	"github.com/KidCarmi/Culvert/internal/upstream"
)

// goldenPath is the committed json.Marshal form of goldenSettings. It was
// generated on main from the root AdminSettings before the type moved here,
// and moved with it unchanged. Regenerate only for a deliberate wire change
// (a compatibility change for every data directory) with
// CULVERT_ADMIN_SETTINGS_GOLDEN_WRITE=1.
var goldenPath = filepath.Join("testdata", "wire_golden.json")

// goldenSettings sets every serialized field of Settings, and of every type
// it holds, to a non-zero value, so the golden bytes carry each JSON name.
// requireEverySerializedFieldSet enforces that, so a field added later without
// a value here fails instead of escaping the fixture.
func goldenSettings() Settings {
	return Settings{
		DefaultAction:         "deny",
		RequireCommit:         true,
		IPFilterMode:          "allowlist",
		IPFilterList:          []string{"10.0.0.0/8", "192.0.2.7"},
		RateLimitRPM:          600,
		RateLimitExemptions:   []string{"198.51.100.0/24"},
		ConnLimitMaxPerIP:     64,
		ConnLimitEnabled:      true,
		RewriteRules:          []rewrite.Rule{goldenRewriteRule(1, "rw-golden-1")},
		RewriteRulesSaved:     true,
		RewriteSeedIdentities: []rewrite.Rule{goldenRewriteRule(2, "rw-golden-2")},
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
		TrafficKeyRotationReceipts: []TrafficRotationReceipt{{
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
		UpstreamProxies:        []upstream.Entry{{URL: "http://legacy-upstream.example:3128"}},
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
		UpstreamPreparedDowngrade: &UpstreamDowngradeMarker{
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
		ThreatFeedURLhausOff:                  true,
		ThreatFeedOpenPhishOff:                true,
		ThreatFeedURLhausAuthKey:              "golden-not-a-real-key-0123456789",
		ThreatFeedChoiceUnknown:               true,
		RateLimitSaved:                        true,
		IPFilterSaved:                         true,
		ConnLimitSaved:                        true,
		OTLPSaved:                             true,
		MetricsTokenSaved:                     true,
		NetworkSettingsSaved:                  true,
		UISANsSaved:                           true,
		UIAllowIPsSaved:                       true,
	}
}

func goldenRewriteRule(id int, stableID string) rewrite.Rule {
	return rewrite.Rule{
		ID: id, StableID: stableID, Host: "rewrite.example",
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

func requireEverySerializedFieldSet(t *testing.T, what string, s Settings) {
	t.Helper()
	if unset := unsetSerializedFields(reflect.ValueOf(s), "Settings"); len(unset) != 0 {
		t.Fatalf("%s leaves serialized fields zero, so the golden bytes do not carry them: %v", what, unset)
	}
}

func readGolden(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestGolden_WireFormRoundTrips pins admin_settings.json's wire form: the
// fully populated value marshals to the committed bytes, Decode turns those
// bytes into a value with every field set, and that value re-encodes to the
// same bytes. A renamed JSON name, a dropped or added field, or a changed
// field type changes these bytes.
func TestGolden_WireFormRoundTrips(t *testing.T) {
	golden := goldenSettings()
	requireEverySerializedFieldSet(t, "goldenSettings", golden)
	b, err := json.Marshal(golden)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("CULVERT_ADMIN_SETTINGS_GOLDEN_WRITE") == "1" {
		if err := os.WriteFile(goldenPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := readGolden(t)
	if !bytes.Equal(b, want) {
		t.Fatalf("the wire form of a fully populated Settings changed:\n got %s\nwant %s", b, want)
	}
	decoded, err := Decode(want)
	if err != nil {
		t.Fatalf("Decode the golden bytes: %v", err)
	}
	requireEverySerializedFieldSet(t, "the decoded golden bytes", decoded)
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, want) {
		t.Fatalf("the golden bytes do not round-trip through Decode:\n got %s\nwant %s", again, want)
	}
}

// Negative control: the coverage walker reports a zero field at any depth,
// an empty collection and a nil pointer, and ignores unexported and
// `json:"-"` fields.
func TestGolden_CoverageWalkerFindsUnsetFields(t *testing.T) {
	g := goldenSettings()
	g.UpstreamProxiesV2.Entries[0].Credential.SetBy = ""
	g.BlocklistFeeds[0].Interval = ""
	g.TrafficKeyRotationReceipts[0].TS = ""
	g.OTLPHeaders = map[string]string{}
	g.UpstreamPreparedDowngrade = nil
	g.LogRetentionSaved = false
	got := strings.Join(unsetSerializedFields(reflect.ValueOf(g), "Settings"), " ")
	for _, want := range []string{
		"Settings.UpstreamProxiesV2.Entries[].Credential.SetBy",
		"Settings.BlocklistFeeds[].Interval",
		"Settings.TrafficKeyRotationReceipts[].TS",
		"Settings.OTLPHeaders",
		"Settings.UpstreamPreparedDowngrade",
		"Settings.LogRetentionSaved",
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

// Decode's error is encoding/json's own (same type, same text), so the
// application's corrupt-file classification is unchanged, and the result on
// error is the zero Settings, never a partial decode.
func TestDecode_ErrorIsEncodingJSONsAndResultIsZero(t *testing.T) {
	cases := map[string]struct {
		in   string
		want any
	}{
		"syntax":          {`{"default_action":`, new(*json.SyntaxError)},
		"trailing data":   {`{} {}`, new(*json.SyntaxError)},
		"empty":           {``, new(*json.SyntaxError)},
		"type after data": {`{"default_action":"deny","rate_limit_rpm":"600"}`, new(*json.UnmarshalTypeError)},
		"nested type":     {`{"blocklist_feeds":[{"url":7}]}`, new(*json.UnmarshalTypeError)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Decode([]byte(c.in))
			var direct Settings
			want := json.Unmarshal([]byte(c.in), &direct)
			if err == nil || want == nil {
				t.Fatalf("Decode err %v, encoding/json err %v: both must fail", err, want)
			}
			if err.Error() != want.Error() || reflect.TypeOf(err) != reflect.TypeOf(want) {
				t.Fatalf("Decode error %T %q, encoding/json %T %q", err, err, want, want)
			}
			if !errors.As(err, c.want) {
				t.Fatalf("Decode error %T is not %T", err, c.want)
			}
			if !reflect.ValueOf(got).IsZero() {
				t.Fatalf("Decode returned a partial value on error: %+v", got)
			}
		})
	}
}

// Load is os.ReadFile then Decode: a missing file is fs.ErrNotExist with the
// zero value, a present file decodes exactly as Decode does, and a corrupt
// file returns Decode's error.
func TestLoad_ReadsThenDecodes(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "absent.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load of a missing file: %v, want fs.ErrNotExist", err)
	}
	present := filepath.Join(dir, "admin_settings.json")
	if err := os.WriteFile(present, readGolden(t), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(present)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Decode(readGolden(t))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Load differs from Decode of the same bytes (err %v)", err)
	}
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte(`{"x":`), 0o600); err != nil {
		t.Fatal(err)
	}
	var syn *json.SyntaxError
	if got, err := Load(corrupt); !errors.As(err, &syn) || !reflect.ValueOf(got).IsZero() {
		t.Fatalf("Load of a corrupt file: %v %+v", err, got)
	}
	// Load writes nothing: the corrupt file is still there, unrenamed.
	if _, err := os.Stat(corrupt); err != nil {
		t.Fatalf("Load moved or removed the corrupt file: %v", err)
	}
}
