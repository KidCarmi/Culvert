package secscan

import (
	"encoding/binary"
	"testing"
)

// The body scan runs once per buffered response, so reporting its outcome
// (F-018) must not cost that path anything: the Outcome is a string constant
// returned beside the Result, and on the uncached path it rides the channel
// the scan already allocates. ScanBody is benchmarked rather than
// ScanBodyOutcome so the same file measures the revision before the outcome
// existed and the one after.
//
// Run:
//
//	go test -run '^$' -bench 'BenchmarkScanBody_' -benchmem -count 6 ./internal/secscan/

// benchClam answers clean without touching the body.
type benchClam struct{}

func (benchClam) Ping() error                                      { return nil }
func (benchClam) Scan([]byte) (name string, found bool, err error) { return "", false, nil }

func benchScanner(b *testing.B) *Scanner {
	b.Helper()
	ss := New(Deps{Clam: benchClam{}})
	ss.Init("", 0, nil)
	b.Cleanup(ss.WaitStatusProbe)
	return ss
}

// The steady state for repeated content: hash, cache hit, clean.
func BenchmarkScanBody_CleanCacheHit(b *testing.B) {
	ss := benchScanner(b)
	data := make([]byte, 4096)
	ss.ScanBody(data) // prime
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ss.ScanBody(data) != nil {
			b.Fatal("clean body blocked")
		}
	}
}

// Every body distinct: the full path — budget context, worker goroutine,
// result channel, cache publish.
func BenchmarkScanBody_CleanUncached(b *testing.B) {
	ss := benchScanner(b)
	data := make([]byte, 4096)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.LittleEndian.PutUint64(data, uint64(i))
		if ss.ScanBody(data) != nil {
			b.Fatal("clean body blocked")
		}
	}
}

// Body scanning off: the gate every buffered response pays when no engine is
// configured.
func BenchmarkScanBody_Disabled(b *testing.B) {
	ss := New(Deps{})
	ss.Init("", 0, nil)
	data := make([]byte, 4096)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ss.ScanBody(data) != nil {
			b.Fatal("disabled scanner blocked")
		}
	}
}
