package audit

import (
	"reflect"
	"testing"
)

// TestGetPersistent_NoPathServesMemoryRing pins GetPersistent's documented
// fallback: with no persistent file configured it serves the in-memory ring
// through the same filter and pagination as GetMemory, including the total.
//
// Before this test the branch was reached only incidentally (a GetPersistent
// call that happened to run before a concurrent deferred open published the
// path), so whether it was covered depended on scheduling and the unsharded
// equivalence audit saw it flip between runs.
func TestGetPersistent_NoPathServesMemoryRing(t *testing.T) {
	restore := ResetForTest()
	t.Cleanup(restore)

	for i := 1; i <= 5; i++ {
		Add(Entry{TS: int64(100 + i), Action: "persistent.fallback", Object: entry(i).Object})
	}

	cases := []struct {
		name                 string
		offset, limit        int
		fromTS, toTS         int64
		wantTotal, wantCount int
	}{
		{name: "all", offset: 0, limit: 10, wantTotal: 5, wantCount: 5},
		{name: "page", offset: 1, limit: 2, wantTotal: 5, wantCount: 2},
		{name: "time window", offset: 0, limit: 10, fromTS: 102, toTS: 104, wantTotal: 3, wantCount: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotPage, gotTotal := GetPersistent(tc.offset, tc.limit, tc.fromTS, tc.toTS)
			wantPage, wantTotal := GetMemory(tc.offset, tc.limit, tc.fromTS, tc.toTS)
			if gotTotal != wantTotal || gotTotal != tc.wantTotal {
				t.Fatalf("total = %d, GetMemory total = %d, want %d", gotTotal, wantTotal, tc.wantTotal)
			}
			if len(gotPage) != tc.wantCount {
				t.Fatalf("page has %d entries, want %d", len(gotPage), tc.wantCount)
			}
			if !reflect.DeepEqual(gotPage, wantPage) {
				t.Fatalf("GetPersistent page %+v differs from GetMemory page %+v", gotPage, wantPage)
			}
		})
	}
}
