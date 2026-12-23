package main

import (
	"reflect"
	"testing"
)

// TestAuditPin_ClusterCAInfoBeforeInitialisation pins clusterCA.Info's
// not-initialised arm: a cluster CA with no certificate reports only
// {"initialized": false}, with no fingerprint or expiry fields.
//
// The process-wide globalClusterCA is initialised by whichever earlier test
// loads or generates it, so a test reading the global reached this arm only
// when it happened to run first. The pin uses its own instance.
func TestAuditPin_ClusterCAInfoBeforeInitialisation(t *testing.T) {
	got := (&clusterCA{}).Info()
	if want := map[string]any{"initialized": false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Info() of an uninitialised cluster CA = %v, want %v", got, want)
	}
}
