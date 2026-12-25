package main

import (
	"fmt"
	"strings"
)

// maxInertDestRulesShown bounds how many rules the row names.
const maxInertDestRulesShown = 5

// checkPolicyInertDestinations warns about active stored rules whose destFQDN
// no destination host can match (validateRuleDestFQDN). The rule doors refuse
// such a value now, but one saved before that keeps loading, and a Block or
// Drop rule among them blocks nothing while the rule list shows it as active.
// Contributes nothing when every active rule can match. Report-only.
func checkPolicyInertDestinations(rules []PolicyRule) []OperatorContractCheck {
	var named []string
	total := 0
	for i := range rules {
		r := &rules[i]
		if !ruleIsEnabled(r) || validateRuleDestFQDN(r.DestFQDN) == nil {
			continue
		}
		total++
		if total <= maxInertDestRulesShown {
			name := r.Name
			if name == "" {
				name = r.ID
			}
			named = append(named, fmt.Sprintf("%q (%s, destination %q)", boundedRuleName(name), r.Action, boundedRuleName(r.DestFQDN)))
		}
	}
	if total == 0 {
		return nil
	}
	list := strings.Join(named, ", ")
	if more := total - len(named); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return []OperatorContractCheck{{
		Code:   "policy_inert_destination",
		Status: diagWarn,
		Message: fmt.Sprintf("%d active policy rule(s) have a destination that matches no host, so they have no effect and the traffic they name is decided by a later rule or the default action: %s",
			total, list),
		OperatorAction: `Edit each rule's destination to a host name only: "example.com" (which also covers its subdomains), "*.example.com" or an IP address, without https://, a port or a path. Or remove the rule.`,
	}}
}
