package main

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/crewjam/saml"
)

// samlSigningCertWarnWindow is how far ahead of the last usable IdP signing
// certificate's expiry the diagnostic starts warning.
const samlSigningCertWarnWindow = 30 * 24 * time.Hour

// checkSAMLIdPSigningCert reports live SAML providers whose IdP signing
// certificate(s) have expired or are about to. Report-only: it reads the
// metadata the provider is already serving and changes no validation.
//
// Why it matters: XML-signature validation rejects an assertion signed by a
// certificate outside its validity window ("Cert is not valid at this time"),
// so at the certificate's NotAfter every browser SSO login through the provider
// starts failing, admin-console SSO included. The date is in the metadata from
// the moment the provider is configured, but nothing surfaced it; the first
// signal was users unable to sign in.
//
// Only the LATEST-expiring signing certificate is judged: an IdP mid-rotation
// publishes the old and the new certificate together, and the old one lapsing
// is then expected, not a fault.
// Code: saml_idp_signing_cert — FAIL once every signing certificate has
// expired, WARN inside samlSigningCertWarnWindow. Contributes nothing otherwise.
func checkSAMLIdPSigningCert() []OperatorContractCheck {
	if idpRegistry == nil {
		return nil
	}
	now := time.Now()
	var checks []OperatorContractCheck
	for _, prov := range idpRegistry.EnabledProviders() {
		sp, ok := prov.(*SAMLProvider)
		if !ok || sp == nil || sp.sp == nil || sp.profile == nil {
			continue
		}
		label := sp.profile.Name
		if label == "" {
			label = sp.profile.ID
		}
		remote := sp.cfg != nil && sp.cfg.MetadataURL != ""
		if c, ok := samlSigningCertCheck(label, remote, samlLatestSigningCertExpiry(sp.sp.IDPMetadata), now); ok {
			checks = append(checks, c)
		}
	}
	return checks
}

// samlLatestSigningCertExpiry returns the latest NotAfter among the signing
// certificates in an IdP's metadata, selected the way the SAML library selects
// them for signature validation (KeyDescriptor use "signing" or unset). Zero
// when the metadata carries no parseable signing certificate.
func samlLatestSigningCertExpiry(ed *saml.EntityDescriptor) time.Time {
	var latest time.Time
	if ed == nil {
		return latest
	}
	for i := range ed.IDPSSODescriptors {
		keys := ed.IDPSSODescriptors[i].KeyDescriptors
		for j := range keys {
			kd := &keys[j]
			if kd.Use != "" && kd.Use != "signing" {
				continue
			}
			for _, c := range kd.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
				if err != nil {
					continue
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					continue
				}
				if cert.NotAfter.After(latest) {
					latest = cert.NotAfter
				}
			}
		}
	}
	return latest
}

// samlSigningCertCheck turns one provider's latest signing-certificate expiry
// into a diagnostic row; ok is false when there is nothing to report.
func samlSigningCertCheck(label string, remoteMetadata bool, expiry, now time.Time) (OperatorContractCheck, bool) {
	if expiry.IsZero() || expiry.Sub(now) > samlSigningCertWarnWindow {
		return OperatorContractCheck{}, false
	}
	action := "Get the IdP's current metadata (its administrator must issue a new signing certificate if none exists) and paste it into the provider in Objects → Identity Providers."
	if remoteMetadata {
		action = "Ask the IdP's administrator to issue a new signing certificate and publish it in the metadata, then re-save the provider in Objects → Identity Providers so Culvert fetches the new metadata."
	}
	date := expiry.UTC().Format("2006-01-02 15:04 UTC")
	if !expiry.After(now) {
		return OperatorContractCheck{
			Code:   "saml_idp_signing_cert",
			Status: diagFail,
			Message: fmt.Sprintf("SAML identity provider %q: every signing certificate in its metadata has expired (the last on %s) — assertions it signs are rejected, so browser SSO sign-in through this provider is failing",
				label, date),
			OperatorAction: action,
		}, true
	}
	days := int(expiry.Sub(now).Hours() / 24)
	return OperatorContractCheck{
		Code:   "saml_idp_signing_cert",
		Status: diagWarn,
		Message: fmt.Sprintf("SAML identity provider %q: its signing certificate expires on %s (in %d day(s)) and the metadata lists no later one — from then, assertions it signs are rejected and browser SSO sign-in through this provider stops working",
			label, date, days),
		OperatorAction: action,
	}, true
}
