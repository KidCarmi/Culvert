package main

// cluster_store_generations.go — write-generation tracking for cluster.json
// (internal/storegen): whether the persisted cluster state changed after the
// file's last landed write, so a configuration commit that captures an
// unsaved change is recorded not durable.
//
// Marks: every change to the enrolled-node roster, tokens, revocations and
// CA rotation state (markChangedLocked, under mu). saveLocked captures and
// records saved with mu held across the write, so saves land in generation
// order. A Load records that memory is the file (startup only, under mu).
//
// Not marked: heartbeat liveness (UpdateNodeSeen's last-seen time,
// "connected" status, address and version, and the GeoIP country labels
// derived from that address; the heartbeat monitor's
// "disconnected"). It is rewritten every few heartbeats and restored by the
// next one after a restart; marking it would hold cluster.json not durable
// for most of a cluster's life. The saves those paths make still record
// every marked change they carry.

import "github.com/KidCarmi/Culvert/internal/storegen"

// SetGenerations injects the write-generation tracker.
func (cs *ClusterStore) SetGenerations(t *storegen.Tracker) {
	cs.mu.Lock()
	cs.gens = t
	cs.mu.Unlock()
}

// clusterStoreWriteFile is cluster.json's write; a test seam for the
// landed-but-unsynced outcome, which a real filesystem cannot be made to
// produce on demand.
var clusterStoreWriteFile = atomicWriteFile

// markChangedLocked records a change to the persisted state. Caller holds mu
// for writing.
func (cs *ClusterStore) markChangedLocked() { cs.gens.Mutated(cs.path) }

// markLoadedLocked records that memory is the file just loaded. Caller holds
// mu for writing.
func (cs *ClusterStore) markLoadedLocked() { cs.gens.Saved(cs.path, cs.gens.Capture(cs.path)) }
