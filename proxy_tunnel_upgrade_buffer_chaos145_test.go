package main

// proxy_tunnel_upgrade_buffer_chaos145_test.go — CHAOS-145.
//
// The defect these gate: runH1InspectLoop parses every inner request through
// clientBR and every origin response through upstreamBR — two 32 KiB
// bufio.Readers built by newInspectLoopReaders — but the exUpgrade branch fell
// back to relaying the RAW *tls.Conns. Anything the header parse had already
// slurped into either buffer was then read by nobody.
//
// A 101 is bodyless, so resp.Body.Close() drains nothing. bufio.Reader fills
// greedily and a tls.Conn hands back a whole record at a time, so an origin that
// emits its 101 and its first WebSocket frames together — the ordinary case for
// a server that has something to say immediately — has those frames pulled into
// upstreamBR by http.ReadResponse and then abandoned. WebSocket frames are
// length-prefixed, so the peer does not merely lose them: the relay resumes at
// whatever offset follows the buffered region, which is not a frame boundary,
// and the peer reads payload as a frame header.
//
// The same file solves this twice with comments naming the bug class: the
// plain-HTTP WebSocket path hands its buffered reader to bidiRelayCounted
// ("relaying the raw conn would strand them and the target would block") and the
// CONNECT bypass path flushes clientBuf.Reader.Buffered() ("without this they
// are lost and the upstream blocks forever"). idleCopyCounted already takes
// src io.Reader separately from srcConn net.Conn so a buffered reader can be
// relayed while the conn stays the idle-deadline anchor; exUpgrade was the one
// caller that did not use that seam.
//
// These drive the real loop over two real TLS pairs, because the defect lives in
// the H1 transport driver, not in the protocol-neutral runInspectExchange seam.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

// wsFrame renders one unmasked server→client text frame. Real framing matters
// here: the payload length is in the header, which is why a relay that resumes
// mid-stream corrupts rather than truncates.
func wsFrame(payload string) string {
	b := []byte{0x81}
	switch n := len(payload); {
	case n < 126:
		b = append(b, byte(n&0xFF))
	case n <= 0xFFFF:
		b = append(b, 126, byte((n>>8)&0xFF), byte(n&0xFF))
	default:
		panic("wsFrame: payload beyond the 16-bit length form this helper emits")
	}
	return string(append(b, payload...))
}

const chaos145UpgradeRequest = "GET /socket HTTP/1.1\r\n" +
	"Host: bench.example.com\r\n" +
	"Upgrade: websocket\r\n" +
	"Connection: Upgrade\r\n" +
	"Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==\r\n" +
	"Sec-WebSocket-Version: 13\r\n\r\n"

const chaos145UpgradeResponse = "HTTP/1.1 101 Switching Protocols\r\n" +
	"Upgrade: websocket\r\n" +
	"Connection: Upgrade\r\n" +
	"Sec-WebSocket-Accept: HSmrc0sMlYUkAGmm5OPpG2HaGWk=\r\n\r\n"

// upgradeTunnel starts runH1InspectLoop between a test client and a scripted
// origin, as inspectTLSPair builds both legs. client is the browser's end of the
// forged-leaf leg; origin is the server's end of the upstream leg. The returned
// channel closes when the loop returns.
func upgradeTunnel(t *testing.T) (client, origin *tls.Conn, finished <-chan struct{}) {
	t.Helper()
	pool := installBenchCA(t)
	proxyClientLeg, client := inspectTLSPair(t, pool)
	origin, proxyUpstreamLeg := inspectTLSPair(t, pool)
	deadline := time.Now().Add(20 * time.Second)
	for _, c := range []*tls.Conn{client, origin} {
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatalf("set deadline: %v", err)
		}
	}
	t.Cleanup(func() {
		client.Close() //nolint:errcheck // test teardown
		origin.Close() //nolint:errcheck // test teardown
	})

	outer, err := http.NewRequestWithContext(context.Background(), http.MethodConnect, "http://bench.example.com:443", http.NoBody)
	if err != nil {
		t.Fatalf("outer request: %v", err)
	}
	outer.RemoteAddr = "198.51.100.7:40000"
	done := make(chan struct{})
	go func() {
		defer close(done)
		runH1InspectLoop(outer, proxyClientLeg, proxyUpstreamLeg, "bench.example.com", nil, ProxyIdentity{}, nil)
	}()
	return client, origin, done
}

// readExactly reads want bytes or fails, so a stranded-buffer loss surfaces as a
// timeout on the exact byte count rather than as a silent short read.
func readExactly(t *testing.T, r io.Reader, want int, what string) []byte {
	t.Helper()
	buf := make([]byte, want)
	n, err := io.ReadFull(r, buf)
	if err != nil {
		t.Fatalf("%s: read %d of %d bytes: %v\n"+
			"A short read here is the defect: the bytes the header parse buffered were "+
			"relayed by nobody.", what, n, want, err)
	}
	return buf
}

// TestCHAOS145FramesPipelinedWithThe101SurviveTheUpgrade is THE REPRODUCTION.
// The origin writes its 101 and its first three frames in ONE write, so they
// land in one TLS record and http.ReadResponse pulls all of it into upstreamBR.
// Base behaviour: the client gets the 101 and then nothing at all.
func TestCHAOS145FramesPipelinedWithThe101SurviveTheUpgrade(t *testing.T) {
	client, origin, finished := upgradeTunnel(t)

	clientBR := bufio.NewReader(client)
	if _, err := io.WriteString(client, chaos145UpgradeRequest); err != nil {
		t.Fatalf("client: write upgrade: %v", err)
	}

	originBR := bufio.NewReader(origin)
	if _, err := http.ReadRequest(originBR); err != nil {
		t.Fatalf("origin: read upgrade request: %v", err)
	}
	frames := wsFrame("hello") + wsFrame("world") + wsFrame("third")
	// ONE write: the 101 and the frames share a TLS record, which is what makes
	// the greedy bufio fill swallow the frames behind the header parse.
	if _, err := io.WriteString(origin, chaos145UpgradeResponse+frames); err != nil {
		t.Fatalf("origin: write 101+frames: %v", err)
	}

	resp, err := http.ReadResponse(clientBR, nil)
	if err != nil {
		t.Fatalf("client: read 101: %v", err)
	}
	resp.Body.Close() //nolint:errcheck // bodyless 101
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("client: status = %d, want 101", resp.StatusCode)
	}

	got := readExactly(t, clientBR, len(frames), "client: frames after the 101")
	if string(got) != frames {
		t.Errorf("relayed frame stream does not match what the origin sent.\n got %q\nwant %q", got, frames)
	}

	client.Close() //nolint:errcheck // end the relay
	origin.Close() //nolint:errcheck // end the relay
	<-finished
}

// TestCHAOS145TheRelayResumesOnAFrameBoundary is the corruption half. The origin
// pipelines two frames with the 101 and sends a third only after the relay is
// running, so the buffered region and the live region are distinguishable. If
// the buffered region is skipped, the client's stream starts at the third frame
// while it is still looking for the first — payload read as a frame header.
func TestCHAOS145TheRelayResumesOnAFrameBoundary(t *testing.T) {
	client, origin, finished := upgradeTunnel(t)

	clientBR := bufio.NewReader(client)
	if _, err := io.WriteString(client, chaos145UpgradeRequest); err != nil {
		t.Fatalf("client: write upgrade: %v", err)
	}
	originBR := bufio.NewReader(origin)
	if _, err := http.ReadRequest(originBR); err != nil {
		t.Fatalf("origin: read upgrade request: %v", err)
	}

	buffered := wsFrame("buffered-one") + wsFrame("buffered-two")
	if _, err := io.WriteString(origin, chaos145UpgradeResponse+buffered); err != nil {
		t.Fatalf("origin: write 101+buffered frames: %v", err)
	}
	resp, err := http.ReadResponse(clientBR, nil)
	if err != nil {
		t.Fatalf("client: read 101: %v", err)
	}
	resp.Body.Close() //nolint:errcheck // bodyless 101
	// Now the relay is live; this frame is NOT in any buffer.
	live := wsFrame("live-after-relay")
	if _, err := io.WriteString(origin, live); err != nil {
		t.Fatalf("origin: write live frame: %v", err)
	}

	want := buffered + live
	got := readExactly(t, clientBR, len(want), "client: buffered+live stream")
	if string(got) != want {
		t.Errorf("the client's stream is not contiguous across the buffered/live seam.\n got %q\nwant %q\n"+
			"A stream that begins at the LIVE frame means the buffered region was skipped, "+
			"and the peer is now reading payload as a frame header.", got, want)
	}

	client.Close() //nolint:errcheck // end the relay
	origin.Close() //nolint:errcheck // end the relay
	<-finished
}

// TestCHAOS145FramesPipelinedWithTheUpgradeRequestSurvive is the CLIENT-leg
// mirror: a client that pipelines its first frame behind the upgrade request has
// it slurped into clientBR by http.ReadRequest. Base behaviour strands it, and
// the origin blocks for a message it was sent — the exact wedge the plain-HTTP
// WebSocket path's comment describes.
func TestCHAOS145FramesPipelinedWithTheUpgradeRequestSurvive(t *testing.T) {
	client, origin, finished := upgradeTunnel(t)

	clientFrames := wsFrame("client-first") + wsFrame("client-second")
	// ONE write: the upgrade request and the client's first frames share a record.
	if _, err := io.WriteString(client, chaos145UpgradeRequest+clientFrames); err != nil {
		t.Fatalf("client: write upgrade+frames: %v", err)
	}

	originBR := bufio.NewReader(origin)
	if _, err := http.ReadRequest(originBR); err != nil {
		t.Fatalf("origin: read upgrade request: %v", err)
	}
	if _, err := io.WriteString(origin, chaos145UpgradeResponse); err != nil {
		t.Fatalf("origin: write 101: %v", err)
	}
	clientBR := bufio.NewReader(client)
	resp, err := http.ReadResponse(clientBR, nil)
	if err != nil {
		t.Fatalf("client: read 101: %v", err)
	}
	resp.Body.Close() //nolint:errcheck // bodyless 101

	got := readExactly(t, originBR, len(clientFrames), "origin: frames pipelined with the upgrade request")
	if string(got) != clientFrames {
		t.Errorf("client→origin frame stream does not match what the client sent.\n got %q\nwant %q", got, clientFrames)
	}

	client.Close() //nolint:errcheck // end the relay
	origin.Close() //nolint:errcheck // end the relay
	<-finished
}

// TestCHAOS145RelayCarriesMoreThanOneBufferAfterTheHandoff guards the fix's own
// risk: handing a bufio.Reader to idleCopyCounted changes the buffer decision
// (relayCopyReadsBuffer sees bufio's WriterTo and checks out no pooled buffer).
// A payload several times the 32 KiB reader must still cross intact, so the
// handoff cannot be mistaken for "drain the buffer, then stall".
func TestCHAOS145RelayCarriesMoreThanOneBufferAfterTheHandoff(t *testing.T) {
	client, origin, finished := upgradeTunnel(t)

	clientBR := bufio.NewReader(client)
	if _, err := io.WriteString(client, chaos145UpgradeRequest); err != nil {
		t.Fatalf("client: write upgrade: %v", err)
	}
	originBR := bufio.NewReader(origin)
	if _, err := http.ReadRequest(originBR); err != nil {
		t.Fatalf("origin: read upgrade request: %v", err)
	}

	pipelined := wsFrame("head-of-stream")
	if _, err := io.WriteString(origin, chaos145UpgradeResponse+pipelined); err != nil {
		t.Fatalf("origin: write 101+frame: %v", err)
	}
	resp, err := http.ReadResponse(clientBR, nil)
	if err != nil {
		t.Fatalf("client: read 101: %v", err)
	}
	resp.Body.Close() //nolint:errcheck // bodyless 101

	const bulkFrames = 64 // 64 x ~1 KiB payloads = well past inspectLoopReadBufSize
	var bulk bytes.Buffer
	for i := 0; i < bulkFrames; i++ {
		bulk.WriteString(wsFrame(fmt.Sprintf("%04d:", i) + string(bytes.Repeat([]byte("x"), 1000))))
	}
	errc := make(chan error, 1)
	go func() {
		_, err := origin.Write(bulk.Bytes())
		errc <- err
	}()

	want := pipelined + bulk.String()
	got := readExactly(t, clientBR, len(want), "client: pipelined frame + bulk stream")
	if string(got) != want {
		t.Errorf("stream corrupted across the buffered→live handoff at %d bulk frames", bulkFrames)
	}
	if err := <-errc; err != nil {
		t.Errorf("origin: bulk write: %v", err)
	}

	client.Close() //nolint:errcheck // end the relay
	origin.Close() //nolint:errcheck // end the relay
	<-finished
}

// TestCHAOS145AnUpgradeWithNothingPipelinedIsUnchanged is the NEGATIVE CONTROL.
// When neither reader holds anything behind the handshake, the fix must relay
// exactly the bytes that follow and inject none of its own — otherwise a green
// suite above would only prove that something was delivered, not that the right
// thing was.
func TestCHAOS145AnUpgradeWithNothingPipelinedIsUnchanged(t *testing.T) {
	client, origin, finished := upgradeTunnel(t)

	clientBR := bufio.NewReader(client)
	if _, err := io.WriteString(client, chaos145UpgradeRequest); err != nil {
		t.Fatalf("client: write upgrade: %v", err)
	}
	originBR := bufio.NewReader(origin)
	if _, err := http.ReadRequest(originBR); err != nil {
		t.Fatalf("origin: read upgrade request: %v", err)
	}
	// 101 ALONE — a separate write, and nothing follows it until the relay runs.
	if _, err := io.WriteString(origin, chaos145UpgradeResponse); err != nil {
		t.Fatalf("origin: write 101: %v", err)
	}
	resp, err := http.ReadResponse(clientBR, nil)
	if err != nil {
		t.Fatalf("client: read 101: %v", err)
	}
	resp.Body.Close() //nolint:errcheck // bodyless 101
	if n := clientBR.Buffered(); n != 0 {
		t.Fatalf("client holds %d bytes behind the 101; this control requires an empty buffer", n)
	}

	// Both directions, after the switch, with nothing stranded anywhere.
	down := wsFrame("origin-says")
	if _, err := io.WriteString(origin, down); err != nil {
		t.Fatalf("origin: write frame: %v", err)
	}
	if got := readExactly(t, clientBR, len(down), "client: origin frame"); string(got) != down {
		t.Errorf("origin→client = %q, want %q", got, down)
	}
	up := wsFrame("client-says")
	if _, err := io.WriteString(client, up); err != nil {
		t.Fatalf("client: write frame: %v", err)
	}
	if got := readExactly(t, originBR, len(up), "origin: client frame"); string(got) != up {
		t.Errorf("client→origin = %q, want %q", got, up)
	}

	client.Close() //nolint:errcheck // end the relay
	origin.Close() //nolint:errcheck // end the relay
	<-finished
}
