package supportupload

import (
	"context"
	"net/http/httptest"
	"runtime"
	"testing"
)

// chunk_bound_chaos140_test.go — CHAOS-140, engine half.
//
// The gateway's :init response is the only place a REMOTE party picks a number
// that sizes memory on this appliance, and before this round `chunk_size` went
// straight into make([]byte, n) with a floor at <= 0 and no ceiling. These
// gates pin the bound at the allocation, the right-sizing beside it, and the
// distinction between the two — a gateway anomaly is reported, a small bundle
// is not.

func TestCHAOS140_BoundChunkSize(t *testing.T) {
	for _, tc := range []struct {
		name        string
		gateway     int64
		size        int64
		wantN       int64
		wantClamped bool
	}{
		{"ordinary size below the bundle", 8, 100, 8, false},
		{"zero means the default, right-sized to the bundle", 0, 100, 100, false},
		{"negative means the default too", -1, 100, 100, false},
		{"default against a large bundle is untouched", defaultChunkSize, 1 << 30, defaultChunkSize, false},
		{"the ceiling itself is not a correction", MaxChunkSize, 1 << 40, MaxChunkSize, false},
		{"one byte past the ceiling is corrected", MaxChunkSize + 1, 1 << 40, MaxChunkSize, true},
		{"an absurd value is corrected, then right-sized", 1 << 62, 12, 12, true},
		{"the largest int64 does not overflow the bound", 1<<63 - 1, 1 << 40, MaxChunkSize, true},
		{"an unknown size is bounded without right-sizing", 1 << 62, 0, MaxChunkSize, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, clamped := BoundChunkSize(tc.gateway, tc.size)
			if n != tc.wantN || clamped != tc.wantClamped {
				t.Fatalf("BoundChunkSize(%d, %d) = (%d, %v), want (%d, %v)",
					tc.gateway, tc.size, n, clamped, tc.wantN, tc.wantClamped)
			}
			if n <= 0 && tc.size > 0 {
				t.Fatalf("a transfer of %d bytes cannot proceed with a %d-byte buffer", tc.size, n)
			}
			if n > MaxChunkSize {
				t.Fatalf("BoundChunkSize returned %d, past the %d ceiling", n, MaxChunkSize)
			}
		})
	}
}

// TestCHAOS140_UploadDoesNotAllocateTheGatewaysNumber is the engine's
// reproduction: a gateway advertising 1 GiB for a 43-byte bundle must not make
// this process allocate 1 GiB. TotalAlloc is cumulative and monotonic, so the
// delta across the call is an exact oracle for "how many bytes did this
// transfer ask the allocator for" — it does not depend on GC timing or on
// whether the pages were ever faulted in.
func TestCHAOS140_UploadDoesNotAllocateTheGatewaysNumber(t *testing.T) {
	const advertised = 1 << 30
	g := &mockGateway{chunkSize: advertised}
	srv := httptest.NewServer(g)
	defer srv.Close()
	c := testClient(t, srv)

	data := []byte("culvert-encrypted-bundle-payload-abcdefghij")
	m := Meta{CaseID: "CASE-140", BundleID: "csb_chunk", BundleSHA256: sha256hex(data)}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	rec, err := c.Upload(context.Background(), m, newReaderAt(data), int64(len(data)))
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if rec.BundleSHA256 != m.BundleSHA256 {
		t.Fatalf("receipt hash %q != bundle hash %q", rec.BundleSHA256, m.BundleSHA256)
	}
	// The whole transfer — JSON encoding, HTTP, the read buffer — stays far
	// under the advertised size. Before the bound, the delta was >= 1 GiB.
	const ceiling = 1 << 20
	if delta := after.TotalAlloc - before.TotalAlloc; delta > ceiling {
		t.Fatalf("transfer of a %d-byte bundle allocated %d bytes against an advertised chunk_size of %d; want under %d",
			len(data), delta, advertised, ceiling)
	}
}

// TestCHAOS140_AbsurdChunkSizeIsNotFatal pins the other end of the same input:
// a value past the allocator's own limit used to raise
// "makeslice: len out of range" out of the transfer.
func TestCHAOS140_AbsurdChunkSizeIsNotFatal(t *testing.T) {
	g := &mockGateway{chunkSize: 1 << 62}
	srv := httptest.NewServer(g)
	defer srv.Close()
	c := testClient(t, srv)

	data := []byte("x")
	m := Meta{CaseID: "CASE-140", BundleID: "csb_absurd", BundleSHA256: sha256hex(data)}
	defer func() {
		if v := recover(); v != nil {
			t.Fatalf("Upload panicked on a gateway-advertised chunk_size: %v", v)
		}
	}()
	if _, err := c.Upload(context.Background(), m, newReaderAt(data), int64(len(data))); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if string(g.received) != "x" {
		t.Fatalf("gateway assembled %q, want %q", g.received, "x")
	}
}
