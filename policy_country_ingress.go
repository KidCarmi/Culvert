package main

import (
	"fmt"
	"strings"

	"golang.org/x/text/language"
)

// validateRuleDestCountry refuses a destCountry entry no destination can have.
//
// matchCountry compares the entry with the two-letter code the GeoIP database
// returns, ignoring case and nothing else. "UK" (the code is GB), "Germany",
// "USA" or " RU" was accepted and never matched, which is fail-open for a Drop
// rule under first-match-wins. The value is never canonicalized: a stored rule
// keeps loading and deciding as before, and Diagnostics names it.
func validateRuleDestCountry(codes []string) error {
	for _, c := range codes {
		if err := validateCountryCode(c); err != nil {
			return err
		}
	}
	return nil
}

// validateCountryCode is deliberately permissive about WHICH codes exist: it
// accepts every code the region registry lists as current, plus the ones GeoIP
// databases use outside ISO 3166-1 (XK for Kosovo, EU and AP for addresses
// registered to a region). It refuses only what cannot match.
func validateCountryCode(c string) error {
	bad := fmt.Errorf(`destCountry %q is not a two-letter ISO 3166-1 country code (for example "DE")`, sanitizeLog(boundedRuleName(c)))
	if len(c) != 2 {
		return bad
	}
	code := strings.ToUpper(c)
	switch code {
	case "XK", "EU", "AP":
		return nil
	}
	region, err := language.ParseRegion(code)
	if err != nil {
		return bad
	}
	if now := region.Canonicalize(); now.String() != code && now.IsCountry() {
		return fmt.Errorf("destCountry %q is not a country code in use; the current code is %q", code, now.String())
	}
	if !region.IsCountry() {
		return bad
	}
	return nil
}
