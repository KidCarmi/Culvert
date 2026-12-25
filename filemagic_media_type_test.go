package main

// filemagic_media_type_test.go — the polyglot block judges the media TYPE a
// response declares: common honest labels for a file kind are accepted, and a
// parameter naming an accepted type does not excuse a disguise.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/KidCarmi/Culvert/internal/reqlog"
)

func mediaTypeBody(magic string) []byte {
	return append([]byte(magic), bytes.Repeat([]byte("A"), 512)...)
}

var (
	mediaTypeZstd  = mediaTypeBody("\x28\xb5\x2f\xfd")
	mediaTypeXZ    = mediaTypeBody("\xfd7zXZ\x00")
	mediaTypeBzip2 = mediaTypeBody("BZh9")
	mediaTypeELF   = mediaTypeBody("\x7fELF")
)

func TestPolyglotBlock_JudgesTheMediaType(t *testing.T) {
	const (
		s3Default   = "binary/octet-stream"
		ociLayer    = "application/vnd.oci.image.layer.v1.tar"
		ociForeign  = "application/vnd.oci.image.layer.nondistributable.v1.tar"
		dockerLayer = "application/vnd.docker.image.rootfs.diff.tar"
		dockerFgn   = "application/vnd.docker.image.rootfs.foreign.diff.tar"
		peIANA      = "application/vnd.microsoft.portable-executable"
	)
	cases := []struct {
		name  string
		body  []byte
		ct    string
		block bool
	}{
		// S3 stores an object under this label when the uploader names none.
		{"zip, S3 default", containerZip, s3Default, false},
		{"gzip, S3 default", containerGzip, s3Default, false},
		{"program, S3 default", containerPE, s3Default, false},
		{"zstd, S3 default", mediaTypeZstd, s3Default, false},
		{"OCI layer, gzip", containerGzip, ociLayer + "+gzip", false},
		{"OCI layer, zstd", mediaTypeZstd, ociLayer + "+zstd", false},
		{"OCI foreign layer, gzip", containerGzip, ociForeign + "+gzip", false},
		{"OCI foreign layer, zstd", mediaTypeZstd, ociForeign + "+zstd", false},
		{"Docker layer, gzip", containerGzip, dockerLayer + ".gzip", false},
		{"Docker layer, zstd", mediaTypeZstd, dockerLayer + ".zstd", false},
		{"Docker foreign layer, gzip", containerGzip, dockerFgn + ".gzip", false},
		{"program, Apache label", containerPE, "application/x-msdos-program", false},
		{"program, IANA label", containerPE, peIANA, false},
		{"zstd, x- label", mediaTypeZstd, "application/x-zstd", false},
		{"tar.xz", mediaTypeXZ, "application/x-tar", false},
		{"tar.bz2", mediaTypeBzip2, "application/x-tar", false},
		{"Firefox add-on", containerZip, "application/x-xpinstall", false},
		{"case and parameters are immaterial", containerZip, " Application/ZIP ; name=a.zip", false},

		// Each label excuses its own kind of file only.
		{"program as OCI layer", containerPE, ociLayer + "+gzip", true},
		{"zip as OCI layer", containerZip, ociLayer + "+gzip", true},
		{"zstd as gzip OCI layer", mediaTypeZstd, ociLayer + "+gzip", true},
		{"program as add-on", containerPE, "application/x-xpinstall", true},
		{"program as zstd", containerPE, "application/x-zstd", true},
		{"program as tar", containerPE, "application/x-tar", true},
		{"zip as program", containerZip, peIANA, true},
		{"Linux program as Windows program", mediaTypeELF, peIANA, true},

		// Not a statement of what the file is, so still refused.
		{"no label", containerZip, "", true},
		{"force-download", containerZip, "application/force-download", true},

		// The way round the check: an accepted type named outside the type.
		{"program as image, parameter", containerPE, "image/png; a=application/octet-stream", true},
		{"program as image, quoted parameter", containerPE, `image/png;x="application/x-msdownload"`, true},
		{"program as page, parameter", containerPE, "text/html; a=binary/octet-stream", true},
		{"zip as image, parameter", containerZip, "image/png; a=application/zip", true},
		{"gzip as image, web-content parameter", containerGzip, "image/png; a=text/html", true},
		{"program as image, stream parameter", containerPE, "image/png; a=text/event-stream", true},
		{"macro-enabled, parameter", containerZip, "application/vnd.ms-excel.sheet.macroEnabled.12; a=application/zip", true},
	}
	for _, node := range []string{"with a scanner", "without a scanner"} {
		t.Run(node, func(t *testing.T) {
			if node == "with a scanner" {
				withBodyScanScanner(t)
			}
			t.Cleanup(reqlog.SwapRingForTest())
			for i := range cases {
				tc := &cases[i]
				t.Run(tc.name, func(t *testing.T) {
					plain, inspect := containerTypeVerdicts(t, tc.body, tc.ct)
					if plain != tc.block || inspect != tc.block {
						t.Errorf("%q: blocked on plain HTTP=%v, inspected HTTPS=%v, want %v on both", tc.ct, plain, inspect, tc.block)
					}
				})
			}
		})
	}
}

// Reading the type only must not lose the streams' exemption when the type
// carries parameters: mixed-replace always has a boundary.
func TestContentShape_StreamTypeWithParametersIsNotRead(t *testing.T) {
	for _, ct := range []string{
		"multipart/x-mixed-replace; boundary=frame", "Text/Event-Stream; charset=utf-8", "application/grpc+proto",
	} {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {ct}}}
		if !contentShapeNotJudged(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://s.example/", http.NoBody), resp) {
			t.Errorf("%q: the stage would wait for the stream's first bytes", ct)
		}
	}
}
