package main

import (
	"fmt"
	"strings"
)

// maxInertRulesShown bounds how many rules one row names.
const maxInertRulesShown = 5

// storedRuleFault is one class of value the rule doors refuse today
// (checkRuleIngress) but a rule saved earlier can still hold. Load keeps such a
// rule, so nothing but Diagnostics tells an operator that it does not do what
// the rule list shows.
type storedRuleFault struct {
	code string
	// value returns the faulty value to show, or "" when the rule is fine.
	value func(r *PolicyRule) string
	label string // names the shown value
	fault string // completes "N active policy rule(s) ..."
	fix   string
}

var storedRuleFaults = []storedRuleFault{
	{
		code:  "policy_inert_destination",
		label: "destination",
		value: func(r *PolicyRule) string {
			if validateRuleDestFQDN(r.DestFQDN) == nil {
				return ""
			}
			return r.DestFQDN
		},
		fault: "have a destination that matches no host, so they have no effect and the traffic they name is decided by a later rule or the default action",
		fix:   `Edit each rule's destination to a host name only: "example.com" (which also covers its subdomains), "*.example.com" or an IP address, without https://, a port or a path. Or remove the rule.`,
	},
	{
		code:  "policy_inert_source",
		label: "source IP",
		value: func(r *PolicyRule) string {
			// An auth rule scopes clients with subjectMatch instead.
			if ruleTypeOf(r) == ruleTypeAuth || validateRuleSourceIP(r.SourceIP) == nil {
				return ""
			}
			return r.SourceIP
		},
		fault: "have a source IP that matches no client, so they have no effect and the traffic they name is decided by a later rule or the default action",
		fix:   `Edit each rule's source IP to one address ("10.0.0.5") or one CIDR ("10.0.0.0/8"), without spaces or a range. Or remove the rule.`,
	},
	{
		code:  "policy_inert_country",
		label: "country",
		value: func(r *PolicyRule) string {
			var bad []string
			for _, c := range r.DestCountry {
				if validateCountryCode(c) != nil {
					bad = append(bad, c)
				}
			}
			if len(bad) == 1 && bad[0] == "" {
				return "(empty)"
			}
			return strings.Join(bad, ",")
		},
		fault: "name a destination country code that no address has, so traffic to the intended country is not matched by it",
		fix:   `Replace each code with the two-letter ISO 3166-1 code, for example "GB" for the United Kingdom.`,
	},
	{
		code:  "policy_ssl_action_unrecognized",
		label: "SSL action",
		value: func(r *PolicyRule) string {
			if ruleTypeOf(r) == ruleTypeAuth || validateRuleSSLAction(r.SSLAction) == nil {
				return ""
			}
			return string(r.SSLAction)
		},
		fault: "have an SSL action the gateway does not recognise, so HTTPS traffic they match is not decrypted or scanned",
		fix:   `Edit each rule and choose Inspect or Bypass.`,
	},
	{
		code:  "policy_schedule_invalid",
		label: "schedule",
		value: func(r *PolicyRule) string {
			s := r.Schedule
			if s == nil {
				return ""
			}
			if s.Timezone != "" && checkScheduleTimezone(s.Timezone) != nil {
				return "time zone " + s.Timezone
			}
			if checkScheduleWindow(s) != nil {
				return strings.Join(s.Days, "/") + " " + s.TimeStart + "-" + s.TimeEnd
			}
			return ""
		},
		fault: "have a schedule the gateway cannot read as written, so they can apply at the wrong times or never",
		fix:   `Edit each rule's schedule: an IANA time zone ("Europe/Berlin"), days as Mon to Sun, and 24-hour times as "09:00". If the time zone is spelled correctly, this node has no time zone database.`,
	},
}

// checkStoredRuleFaults warns about active stored rules holding a value the
// rule doors refuse. One row per class of fault, and none when every active
// rule is fine. Report-only.
func checkStoredRuleFaults(rules []PolicyRule) []OperatorContractCheck {
	var out []OperatorContractCheck
	for i := range storedRuleFaults {
		if c, found := storedRuleFaults[i].check(rules); found {
			out = append(out, c)
		}
	}
	return out
}

func (f *storedRuleFault) check(rules []PolicyRule) (OperatorContractCheck, bool) {
	var named []string
	total := 0
	for i := range rules {
		r := &rules[i]
		if !ruleIsEnabled(r) {
			continue
		}
		v := f.value(r)
		if v == "" {
			continue
		}
		total++
		if total <= maxInertRulesShown {
			name := r.Name
			if name == "" {
				name = r.ID
			}
			kind := string(r.Action)
			if ruleTypeOf(r) == ruleTypeAuth {
				kind = "sign-in rule"
			}
			named = append(named, fmt.Sprintf("%q (%s, %s %q)", boundedRuleName(name), kind, f.label, boundedRuleName(v)))
		}
	}
	if total == 0 {
		return OperatorContractCheck{}, false
	}
	list := strings.Join(named, ", ")
	if more := total - len(named); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return OperatorContractCheck{
		Code:           f.code,
		Status:         diagWarn,
		Message:        fmt.Sprintf("%d active policy rule(s) %s: %s", total, f.fault, list),
		OperatorAction: f.fix,
	}, true
}
