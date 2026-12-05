package main

import (
	"net/http"
	"strings"
)

// referencedObjectStore is the part of a referenced shared-object store
// (category groups, decryption profiles) the DELETE door uses. Both are
// carried by the configuration snapshot, so an accepted delete is published
// (CLU-010).
type referencedObjectStore interface {
	MutateDurable(ifVersion *int64, fn func() error) error
	DeleteByID(id string) (string, error)
	Delete(name string) error
	Version() int64
}

// objectDeleteDoor is the DELETE door shared by the referenced shared objects.
// The caller has checked the role (handler-level requireRole). Action strings
// are literal per object so the audit vocabulary stays greppable.
type objectDeleteDoor struct {
	kind          string // reference kind for deleteBlockedByReferences
	notFound      string // 404 body for an unknown ?id=
	deleteAction  string // audit + configuration-version action
	blockedAction string // audit action of a reference-blocked delete
	// store resolves the process-wide store at request time (never captured
	// at init: tests and restores swap the global).
	store    func() referencedObjectStore
	nameByID func(id string) (string, bool)
}

var categoryGroupDeleteDoor = objectDeleteDoor{
	kind: "category-group", notFound: "group not found",
	deleteAction: "category-group.delete", blockedAction: "category-group.remove.blocked",
	store: func() referencedObjectStore { return globalCategoryGroups },
	nameByID: func(id string) (string, bool) {
		if g := globalCategoryGroups.GetByID(id); g != nil {
			return g.Name, true
		}
		return "", false
	},
}

var decryptionProfileDeleteDoor = objectDeleteDoor{
	kind: "decryption-profile", notFound: "profile not found",
	deleteAction: "decryption-profile.delete", blockedAction: "decryption-profile.remove.blocked",
	store: func() referencedObjectStore { return globalDecryptionProfiles },
	nameByID: func(id string) (string, bool) {
		if p := globalDecryptionProfiles.GetByID(id); p != nil {
			return p.Name, true
		}
		return "", false
	},
}

// serve runs the reference scan and the durable delete as one atomic decision
// under the exclusive side of the reference-integrity gate (Blocker B), then
// audits, versions and publishes. The referential-integrity check uses the
// shared objectReferences walk so its 409 and GET /api/objects/references stay
// a single source of truth.
func (d objectDeleteDoor) serve(w http.ResponseWriter, r *http.Request) {
	refScanDeleteLock()
	defer refScanDeleteUnlock()
	// Stable-ID addressing (rename-safe): resolve to the current name for the
	// reference-integrity check and the audit, then delete by id.
	if id := strings.TrimSpace(r.URL.Query().Get("id")); id != "" {
		d.serveByID(w, r, id)
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	if deleteBlockedByReferences(w, r, d.kind, name, d.blockedAction) {
		return
	}
	store := d.store()
	if err := store.MutateDurable(nil, func() error {
		return store.Delete(name)
	}); writeObjectMutationError(w, err) {
		return
	}
	auditEvent(r, d.deleteAction, name, "")
	saveConfigVersion(sessionAdmin(r), d.deleteAction)
	pubErr := publishClusterSettingChange(d.deleteAction)
	writeClusterSettingResult(w, map[string]any{"ok": true}, pubErr)
}

func (d objectDeleteDoor) serveByID(w http.ResponseWriter, r *http.Request, id string) {
	before, ok := d.nameByID(id)
	if !ok {
		http.Error(w, d.notFound, http.StatusNotFound)
		return
	}
	if deleteBlockedByReferences(w, r, d.kind, before, d.blockedAction) {
		return
	}
	store := d.store()
	var name string
	err := store.MutateDurable(parseIfVersion(r), func() error {
		n, derr := store.DeleteByID(id)
		name = n
		return derr
	})
	if writeObjectMutationError(w, err) {
		return
	}
	auditEventDiffID(r, d.deleteAction, name, id, "", nil, nil)
	saveConfigVersion(sessionAdmin(r), d.deleteAction)
	pubErr := publishClusterSettingChange(d.deleteAction)
	writeClusterSettingResult(w, map[string]any{"ok": true, "version": store.Version()}, pubErr)
}
