package main

// PR3c (durability plan): the bandwidth-policy and node-group DELETE doors
// report a failed save with the 2E-A response. The two CREATE doors are
// flipped in the PR1 characterization table. Each door runs on a broken path
// (500, the `.unpersisted` audit, no config version, the deletion still
// applied in memory) and on a healthy one (negative control: 200, the normal
// audit, still no version — these doors never took one — and the deletion on
// disk after a fresh reload).

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/bandwidth"
	"github.com/KidCarmi/Culvert/internal/nodegroup"
)

func deleteDoorCases() []removeDoorCase {
	return []removeDoorCase{
		{
			name: "bandwidth policy delete", store: durStoreBandwidth(),
			seed: func(t *testing.T) {
				if _, err := globalBandwidth.Add(BandwidthPolicy{
					Name: durBWName, LabelSelector: map[string]string{"env": "dur"}, MaxBytesPerSec: 1024,
				}); err != nil {
					t.Fatal(err)
				}
			},
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiBandwidthPolicies, durReq(t, http.MethodDelete, "/api/cluster/bandwidth?name="+durBWName, actor, nil))
			},
			action: "bandwidth.delete",
			gone: func(_ *testing.T, path string) bool {
				for _, p := range bandwidth.NewManager(path).List() {
					if p.Name == durBWName {
						return false
					}
				}
				return true
			},
		},
		{
			name: "node group delete", store: durStoreNodeGroups(),
			seed: func(t *testing.T) {
				if _, err := globalNodeGroups.Add(NodeGroup{
					Name: durNGName, LabelSelector: map[string]string{"env": "dur"},
				}); err != nil {
					t.Fatal(err)
				}
			},
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(deleteNodeGroupAPI, durReq(t, http.MethodDelete, "/api/cluster/node-groups?name="+durNGName, actor, nil))
			},
			action: "nodegroup.delete",
			gone: func(_ *testing.T, path string) bool {
				_, ok := nodegroup.NewStore(path).Get(durNGName)
				return !ok
			},
		},
	}
}

func TestBandwidthNodeGroupDeleteDoors_FailedSaveReports2EA(t *testing.T) {
	for _, c := range deleteDoorCases() {
		t.Run(c.name, func(t *testing.T) {
			rec, audit, version := runRemoveDoor(t, c, durBrokenPath(t, c.store.file))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500 over the failed save; body=%q", rec.Code, rec.Body.String())
			}
			if want := c.action + ".unpersisted"; audit != want {
				t.Errorf("audit = %q, want %q", audit, want)
			}
			if version {
				t.Error("a config version was committed over a store write that never landed")
			}
			if c.store.live() {
				t.Error("the deletion is not applied in memory: 2E-A must keep enforcement unchanged")
			}
		})
	}
}

func TestBandwidthNodeGroupDeleteDoors_HealthySaveUnchanged(t *testing.T) {
	for _, c := range deleteDoorCases() {
		t.Run(c.name, func(t *testing.T) {
			path := durHealthyPath(t, c.store.file)
			rec, audit, version := runRemoveDoor(t, c, path)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
			}
			if audit != c.action || version {
				t.Errorf("audit = %q version = %v, want %q and no version", audit, version, c.action)
			}
			if c.store.live() || !c.gone(t, path) {
				t.Errorf("deletion live=%v on-disk=%v, want both", !c.store.live(), c.gone(t, path))
			}
		})
	}
}

// A validation refusal is a 400 that changed nothing, never a 2E-A 500: the
// split between AddErr's err and persistErr must survive a broken disk.
func TestBandwidthNodeGroupCreate_ValidationRefusalIsNot2EA(t *testing.T) {
	for _, c := range []struct {
		name  string
		store durStore
		call  func(t *testing.T, actor string) *httptest.ResponseRecorder
	}{
		{"bandwidth", durStoreBandwidth(), func(t *testing.T, actor string) *httptest.ResponseRecorder {
			return durServe(apiBandwidthPolicies, durReq(t, http.MethodPost, "/api/cluster/bandwidth", actor, BandwidthPolicy{MaxBytesPerSec: 1}))
		}},
		{"node group", durStoreNodeGroups(), func(t *testing.T, actor string) *httptest.ResponseRecorder {
			return durServe(createNodeGroupAPI, durReq(t, http.MethodPost, "/api/cluster/node-groups", actor, NodeGroup{Name: durNGName}))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			durIsolateCommon(t)
			c.store.bind(t, durBrokenPath(t, c.store.file))
			actor := durActor()
			since := time.Now().UnixMilli()
			rec := c.call(t, actor)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%q", rec.Code, rec.Body.String())
			}
			if audit := durAuditAction(actor, since); audit != "" {
				t.Errorf("audit = %q, want none for a refused create", audit)
			}
			if c.store.live() {
				t.Error("a refused create changed memory")
			}
		})
	}
}
