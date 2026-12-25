package main

// threatfeed_sources.go — which third-party threat lists this node fetches,
// and the credential one of them requires.
//
// Both lists are on unless the operator turns one off: that is what every
// installed node runs, and an update must not remove a protection by itself.
// The abuse.ch Auth-Key is the operator's own; it is kept in the 0600 admin
// settings file beside the other node credentials and is never returned by
// the API, logged, audited, versioned, exported or sent to another node.

import (
	"fmt"
	"net/http"
	"time"

	"github.com/KidCarmi/Culvert/internal/threatfeed"
)

// threatFeedSourcesView is what the admin API serves. It states whether a key
// is saved and never the key.
func threatFeedSourcesView() map[string]any {
	src := globalThreatFeed.Sources()
	return map[string]any{
		"feed_enabled":         globalThreatFeed.Enabled(),
		"sources":              globalThreatFeed.SourceStatuses(time.Now()),
		"urlhaus_auth_key_set": src.URLhausAuthKey != "",
		"choice_unknown":       adminSettingsChoiceUnavailable.Load(),
	}
}

// GET  /api/security-scan/feeds/sources — each list's state.
// POST /api/security-scan/feeds/sources — turn a list on or off, set or clear
// the URLhaus Auth-Key. Absent fields are left as they are.
//
// Deliberately no saveConfigVersion: the record holds a credential and is
// node-local, the same rule as the /metrics token (see conventions, "UI,
// configuration and API changes"). The audit entry is the change record.
func apiSecFeedSources(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !requireRole(w, r, RoleViewer) {
			return
		}
		jsonOK(w, threatFeedSourcesView())
	case http.MethodPost:
		if !requireRole(w, r, RoleAdmin) {
			return
		}
		var body struct {
			URLhaus        *bool   `json:"urlhaus"`
			OpenPhish      *bool   `json:"openphish"`
			URLhausAuthKey *string `json:"urlhaus_auth_key"`
		}
		if err := decodeJSON(r, &body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if feedChoiceIncomplete(body.URLhaus, body.OpenPhish) {
			http.Error(w, "the saved choice of threat lists was lost; send both urlhaus and openphish to choose again", http.StatusConflict)
			return
		}
		next := globalThreatFeed.Sources()
		keyChange := "unchanged"
		if body.URLhausAuthKey != nil {
			switch {
			case *body.URLhausAuthKey == "":
				keyChange = "cleared"
			case threatfeed.ValidAuthKey(*body.URLhausAuthKey):
				keyChange = "set"
			default:
				http.Error(w, "urlhaus_auth_key must be 16 to 128 letters, digits, '-' or '_'", http.StatusBadRequest)
				return
			}
			next.URLhausAuthKey = *body.URLhausAuthKey
		}
		if body.URLhaus != nil {
			next.URLhaus = *body.URLhaus
		}
		if body.OpenPhish != nil {
			next.OpenPhish = *body.OpenPhish
		}
		// The detail is built from booleans and a three-word vocabulary; the
		// key itself never enters it.
		auditEvent(r, "threatfeed.sources", "updated",
			fmt.Sprintf("urlhaus=%t openphish=%t urlhaus_auth_key=%s", next.URLhaus, next.OpenPhish, keyChange))
		removed := globalThreatFeed.ApplySources(next)
		// After ApplySources: a save in between records the new lists as still
		// unconfirmed, never the old defaults as chosen.
		adminSettingsChoiceUnavailable.Store(false)
		adminSettingsSave()
		view := threatFeedSourcesView()
		view["ok"] = true
		view["removed_domains"] = removed
		jsonOK(w, view)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// feedChoiceIncomplete reports whether a request leaves a list unnamed on a
// node whose saved choice was lost. Absent fields keep their value, and there
// that value is a default nobody chose: naming one list, or only the key, must
// not confirm the other (CHAOS-152).
func feedChoiceIncomplete(urlhaus, openphish *bool) bool {
	return adminSettingsChoiceUnavailable.Load() && (urlhaus == nil || openphish == nil)
}

// releaseThreatFeedSourceGate ends the startup hold on scheduled threat-list
// rounds (HoldSources, scanning_startup.go) once this node knows what the
// operator chose — and refuses it when the node does NOT.
//
// CHAOS-152: the release used to be unconditional, and LoadAdminSettings
// reaches applyAdminThreatFeedSources only on a file it decoded. A settings
// file that exists and cannot be read, and one quarantined as corrupt, both
// left the choice at the compiled DefaultSources() — both lists on, no
// Auth-Key — and the round that followed asked every supplier for its list,
// which is exactly the request the gate exists to prevent. A node that had
// configured an Auth-Key fell back to the credential-less export, so the
// supplier saw unauthenticated traffic from the one customer who presented a
// credential. Refusing keeps the node on its last downloaded copy, which is
// enforcement unchanged and freshness degraded, and that is the right way
// round for an outbound request the operator may have revoked.
func releaseThreatFeedSourceGate() {
	// Enabled() is false when startThreatFeedIfEnabled returned before Init:
	// the feed does not run on this node, there is no round to gate and no
	// request to refuse, so reporting an unknown choice would be noise.
	if adminSettingsChoiceUnavailable.Load() && globalThreatFeed.Enabled() {
		globalThreatFeed.RefuseSources("the admin settings file was unreadable or corrupt, and no admin has chosen the lists since")
		return
	}
	globalThreatFeed.ReleaseSources()
}

// snapshotThreatFeedSources records the current choice for persistence.
func snapshotThreatFeedSources(s *AdminSettings) {
	src := globalThreatFeed.Sources()
	s.ThreatFeedURLhausOff = !src.URLhaus
	s.ThreatFeedOpenPhishOff = !src.OpenPhish
	s.ThreatFeedURLhausAuthKey = src.URLhausAuthKey
	s.ThreatFeedChoiceUnknown = adminSettingsChoiceUnavailable.Load()
}

// applyAdminThreatFeedSources restores the saved choice. The fields are
// "off" flags so that a settings file written before they existed restores
// the default, both lists on.
func applyAdminThreatFeedSources(s *AdminSettings) {
	if s.ThreatFeedChoiceUnknown {
		return // defaults, not a choice: releaseThreatFeedSourceGate refuses
	}
	src := threatfeed.Sources{URLhaus: !s.ThreatFeedURLhausOff, OpenPhish: !s.ThreatFeedOpenPhishOff}
	if threatfeed.ValidAuthKey(s.ThreatFeedURLhausAuthKey) {
		src.URLhausAuthKey = s.ThreatFeedURLhausAuthKey
	}
	if removed := globalThreatFeed.ApplySources(src); removed > 0 {
		logger.Printf("ThreatFeed: %d domain entries of a turned-off list removed at restore", removed)
	}
}
