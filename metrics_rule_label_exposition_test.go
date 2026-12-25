package main

// metrics_rule_label_exposition_test.go — the per-rule hit series must stay
// valid Prometheus text exposition whatever the rule is called.
//
// A policy rule name is free text: the policy API requires only that it is
// non-empty (checkRuleShape, ui_helpers.go). The name becomes the `rule` label
// of culvert_policy_rule_hits_total. The exposition format allows exactly
// three escapes inside a label value (\\, \" and \n) and a scraper rejects
// the WHOLE response on any other one, so a single rule name pasted with a
// tab or a non-breaking space took every culvert_* series away from
// Prometheus, the bundled Grafana dashboard included.

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// parsePromLabelValue reads one quoted label value by the text exposition
// rules and returns the value a scraper would store.
func parsePromLabelValue(quoted string) (string, error) {
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return "", fmt.Errorf("label value is not quoted: %s", quoted)
	}
	body := quoted[1 : len(quoted)-1]
	if !utf8.ValidString(body) {
		return "", fmt.Errorf("label value is not valid UTF-8: %q", body)
	}
	var out strings.Builder
	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case c == '"':
			return "", fmt.Errorf("unescaped quote in label value: %s", quoted)
		case c == '\n':
			return "", fmt.Errorf("raw newline in label value: %q", body)
		case c != '\\':
			out.WriteByte(c)
		case i+1 == len(body):
			return "", fmt.Errorf("trailing backslash in label value: %s", quoted)
		default:
			i++
			switch body[i] {
			case '\\':
				out.WriteByte('\\')
			case '"':
				out.WriteByte('"')
			case 'n':
				out.WriteByte('\n')
			default:
				return "", fmt.Errorf("invalid escape sequence '\\%c' in label value: %s", body[i], quoted)
			}
		}
	}
	return out.String(), nil
}

func TestRuleHitMetric_LabelIsValidExpositionForAnyRuleName(t *testing.T) {
	const prefix, suffix = "culvert_policy_rule_hits_total{rule=", "} 1"
	cases := []struct{ desc, name, want string }{
		{"plain", "allow-clean", "allow-clean"},
		{"hebrew", "חסימת רשתות", "חסימת רשתות"},
		{"tab", "Block\tSocial", "Block\tSocial"},
		{"non-breaking space", "Block\u00a0Social", "Block\u00a0Social"},
		{"zero-width space", "Block\u200bSocial", "Block\u200bSocial"},
		{"right-to-left mark", "Block\u200fSocial", "Block\u200fSocial"},
		{"control character", "Block\x01Social", "Block\x01Social"},
		{"quote", `Block "Social"`, `Block "Social"`},
		{"backslash", `Block\Social`, `Block\Social`},
		{"newline", "Block\nSocial", "Block\nSocial"},
		{"invalid UTF-8", "Block\xffSocial", "Block\uFFFDSocial"},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			// The name is one the policy API accepts, so it can reach the series.
			rule := PolicyRule{Name: tc.name, Priority: 1, Action: ActionAllow}
			if err := validatePolicyRule(rule, nil, 0); err != nil {
				t.Fatalf("policy API refuses rule name %q: %v", tc.name, err)
			}

			rm := newTestRuleMetrics()
			rm.RecordHit(tc.name)
			var b strings.Builder
			rm.WritePrometheus(&b)

			var sample string
			for _, line := range strings.Split(b.String(), "\n") {
				if strings.HasPrefix(line, prefix) {
					sample = line
				}
			}
			if sample == "" || !strings.HasSuffix(sample, suffix) {
				t.Fatalf("no single-line sample for rule %q in:\n%s", tc.name, b.String())
			}
			quoted := strings.TrimSuffix(strings.TrimPrefix(sample, prefix), suffix)
			got, err := parsePromLabelValue(quoted)
			if err != nil {
				t.Fatalf("a scraper rejects the whole /metrics response: %v", err)
			}
			if got != tc.want {
				t.Errorf("rule label reads %q, want %q (sample %s)", got, tc.want, sample)
			}
		})
	}
}
