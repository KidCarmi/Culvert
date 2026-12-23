package main

// filemagic_container_types_test.go — the polyglot block must not refuse a file
// that is honestly labelled with the type of a ZIP-based or gzipped-tar format.
//
// An EPUB, an Android package, an OpenDocument file and an Apple pass ARE ZIP
// files, and a .tar.gz served with a tar label IS gzip, so their magic bytes
// agree with the header. The block compared the header against the archive
// type's own names only and refused all of them, on both legs, on every node
// that buffers bodies for a scanner.

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/KidCarmi/Culvert/internal/reqlog"
)

var (
	containerZip  = append([]byte("PK\x03\x04"), bytes.Repeat([]byte("A"), 512)...)
	containerGzip = append([]byte{0x1f, 0x8b, 0x08}, bytes.Repeat([]byte("A"), 512)...)
	containerPE   = append([]byte("MZ\x90\x00"), bytes.Repeat([]byte("A"), 512)...)
)

func containerTypeResp(body []byte, ct string) *http.Response {
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {ct}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
}

// containerTypeVerdicts serves body as ct through both response legs and
// reports whether each blocked it. A pass must deliver the body intact.
func containerTypeVerdicts(t *testing.T, body []byte, ct string) (plain, inspect bool) {
	t.Helper()
	intact := func(leg string, resp *http.Response) {
		got, err := io.ReadAll(resp.Body)
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s: delivered %d bytes (err=%v), want the %d-byte body intact", leg, len(got), err, len(body))
		}
	}

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://files.example.com/download", http.NoBody)
	r.RemoteAddr = "198.51.100.21:5555"
	resp := containerTypeResp(body, ct)
	defer func() { _ = resp.Body.Close() }()
	plain, err := scanHTTPResponseBody(httptest.NewRecorder(), r, resp, ProxyIdentity{})
	if err != nil {
		t.Fatalf("plain HTTP: %v", err)
	}
	if !plain {
		intact("plain HTTP", resp)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://files.example.com/download", http.NoBody)
	iresp := containerTypeResp(body, ct)
	defer func() { _ = iresp.Body.Close() }()
	br := &spyResponder{}
	switch out := scanInspectBody(req, req, iresp, br, nil, ProxyIdentity{ClientIP: "198.51.100.21"}, "files.example.com", nil, nil); out {
	case scanClean:
		intact("inspected HTTPS", iresp)
	case scanBlocked:
		inspect = true
	default:
		t.Fatalf("inspected HTTPS: outcome %v", out)
	}
	return plain, inspect
}

func TestPolyglotBlock_ContainerFormats(t *testing.T) {
	withBodyScanScanner(t)
	t.Cleanup(reqlog.SwapRingForTest())

	for _, tc := range []struct {
		name  string
		body  []byte
		ct    string
		block bool
	}{
		{"epub", containerZip, "application/epub+zip", false},
		{"android package", containerZip, "application/vnd.android.package-archive", false},
		{"opendocument text", containerZip, "application/vnd.oasis.opendocument.text", false},
		{"opendocument sheet", containerZip, "application/vnd.oasis.opendocument.spreadsheet; charset=binary", false},
		{"apple pass", containerZip, "application/vnd.apple.pkpass", false},
		{"tar.gz as x-tar", containerGzip, "application/x-tar", false},
		{"tar.gz as x-gtar", containerGzip, "application/x-gtar", false},
		{"tar.gz as x-compressed-tar", containerGzip, "application/x-compressed-tar", false},
		{"tar.gz as x-tgz", containerGzip, "application/x-tgz", false},

		// Controls: a real disguise is still refused, including one that borrows
		// a label this change accepts for a different kind of content.
		{"program as image", containerPE, "image/png", true},
		{"program as epub", containerPE, "application/epub+zip", true},
		{"program as tar", containerPE, "application/x-tar", true},
		{"zip as text", containerZip, "text/plain", true},
		{"zip as image", containerZip, "image/png", true},
		{"zip as tar", containerZip, "application/x-tar", true},
		{"gzip as image", containerGzip, "image/png", true},
		{"gzip as epub", containerGzip, "application/epub+zip", true},
		// Macro-enabled Office stays refused: a common malware carrier, and
		// deliberately not one of the types accepted here.
		{"macro-enabled workbook", containerZip, "application/vnd.ms-excel.sheet.macroEnabled.12", true},
		{"macro-enabled document", containerZip, "application/vnd.ms-word.document.macroEnabled.12", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain, inspect := containerTypeVerdicts(t, tc.body, tc.ct)
			if plain != tc.block || inspect != tc.block {
				t.Errorf("%s: blocked on plain HTTP=%v, inspected HTTPS=%v, want %v on both", tc.ct, plain, inspect, tc.block)
			}
		})
	}
}

// An operator who blocks .zip still blocks every ZIP-based format: accepting
// the label only removes the polyglot verdict, never the file-type one.
func TestPolyglotBlock_ZipExtensionBlockStillCoversContainerFormats(t *testing.T) {
	withBodyScanScanner(t)
	t.Cleanup(reqlog.SwapRingForTest())
	if fileBlocker.CheckExt(".zip") == "" {
		fileBlocker.Add(".zip")
		t.Cleanup(func() { fileBlocker.Remove(".zip") })
	}
	if plain, inspect := containerTypeVerdicts(t, containerZip, "application/epub+zip"); !plain || !inspect {
		t.Errorf("with .zip blocked, an EPUB passed: plain HTTP blocked=%v, inspected HTTPS blocked=%v", plain, inspect)
	}
}
