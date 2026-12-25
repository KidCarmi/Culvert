// Package filemagic does magic-byte detection for archive identification and
// polyglot detection — examining the first bytes of a response body to catch
// archives disguised as safe types and Content-Type/content mismatches. It is a
// self-contained leaf (stdlib only) extracted from package main per ADR-0002.
//
// This complements extension-based blocking — magic bytes can't be faked by
// renaming a file or manipulating the URL path. (The glue that consults the
// file blocker, IsBlockedArchive, stays in package main since it needs the
// fileBlocker singleton.)
package filemagic

import (
	"bytes"
	"strings"
)

// isHTTPCompressedWebContent returns true if the Content-Type is a normal web
// content type commonly served with HTTP Content-Encoding compression (gzip,
// br, zstd). When the body hasn't been decompressed, the raw bytes start with
// the compression format's magic — expected, NOT a polyglot disguise. Without
// this, any zstd/gzip/brotli-compressed HTML/CSS/JS would be false-positive
// flagged as "archive disguised as text/html".
func isHTTPCompressedWebContent(mediaType string) bool {
	return hasAnyPrefix(mediaType, []string{
		"text/", "application/javascript", "application/json", "application/xml",
		"application/xhtml", "application/wasm", "image/svg",
	})
}

// MediaType returns the type/subtype of a Content-Type value, lower-cased and
// without its parameters. Match on this, never on the whole value: an origin
// writes the parameters freely, so "image/png; a=application/octet-stream"
// would otherwise pass as octet-stream.
func MediaType(contentType string) string {
	t, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(t))
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// genericBinaryTypes say only "some bytes", so no content contradicts them.
// binary/octet-stream is what Amazon S3 serves when the uploader named no type.
var genericBinaryTypes = []string{"application/octet-stream", "binary/octet-stream"}

// Sig describes a file type signature (magic bytes).
type Sig struct {
	Offset  int    // byte offset where the magic starts
	Magic   []byte // expected bytes at that offset
	Type    string // detected file type (e.g., "PE", "ZIP")
	Ext     string // canonical extension (e.g., ".exe", ".zip")
	Archive bool   // true if this is an archive/container format
}

// knownMagicSigs lists well-known file signatures for dangerous file types.
// Order matters: first match wins.
var knownMagicSigs = []Sig{
	// Executables
	{0, []byte("MZ"), "PE", ".exe", false},                           // DOS/PE executable
	{0, []byte{0x7f, 'E', 'L', 'F'}, "ELF", ".elf", false},           // Linux ELF
	{0, []byte{0xfe, 0xed, 0xfa, 0xce}, "MachO32", ".macho", false},  // macOS Mach-O 32
	{0, []byte{0xfe, 0xed, 0xfa, 0xcf}, "MachO64", ".macho", false},  // macOS Mach-O 64
	{0, []byte{0xcf, 0xfa, 0xed, 0xfe}, "MachO64r", ".macho", false}, // macOS Mach-O 64 reversed

	// Archives (F4)
	{0, []byte("PK\x03\x04"), "ZIP", ".zip", true},                 // ZIP / DOCX / XLSX / JAR
	{0, []byte("PK\x05\x06"), "ZIP-empty", ".zip", true},           // Empty ZIP
	{0, []byte{0x1f, 0x8b}, "GZIP", ".gz", true},                   // gzip
	{0, []byte("Rar!\x1a\x07"), "RAR", ".rar", true},               // RAR v4+
	{0, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, "XZ", ".xz", true}, // XZ
	{0, []byte("7z\xbc\xaf\x27\x1c"), "7Z", ".7z", true},           // 7-Zip
	{0, []byte("BZh"), "BZIP2", ".bz2", true},                      // bzip2
	{0, []byte{0x1f, 0x9d}, "Z-LZW", ".Z", true},                   // compress (LZW)
	{0, []byte{0x28, 0xb5, 0x2f, 0xfd}, "ZSTD", ".zst", true},      // Zstandard

	// ISO / disk images
	{0x8001, []byte("CD001"), "ISO9660", ".iso", true}, // ISO at sector 16

	// Scripts/macros
	{0, []byte("#!"), "Script", ".sh", false}, // shell script
}

// ── Detection windows (CHAOS-129) ────────────────────────────────────────────
//
// Both windows are DERIVED from knownMagicSigs, never written down: adding a
// signature moves them, and TestDetectionWindows_DeriveFromTable fails if a new
// entry would fall outside the window a caller sized its buffer from.
//
// PrefixWindow is the number of leading bytes that suffice to evaluate every
// signature whose magic sits at offset 0 — which is every entry in the table
// except ISO9660, whose "CD001" lives at sector 16 (0x8001). MaxWindow is the
// bytes the WHOLE table needs.
//
// The split exists because the two numbers are four orders of magnitude apart
// (6 bytes against 32 774) and a caller that only wants the content-shape
// verdict on a body nothing else will buffer should not retain 32 KiB per
// in-flight response to reach one signature. Detect already skips any signature
// longer than the data it is handed, so feeding it PrefixWindow bytes is sound
// rather than merely cheap: it cannot misreport, only decline to match ISO9660.
// Computed ONCE at package init, not per call: PrefixWindow is read on the
// proxy response path for every body the content-shape stage sizes a buffer
// for, and re-walking the table there would pay the derivation per response.
var prefixWindow, maxWindow = func() (prefix, widest int) {
	for i := range knownMagicSigs {
		end := knownMagicSigs[i].Offset + len(knownMagicSigs[i].Magic)
		if end > widest {
			widest = end
		}
		if knownMagicSigs[i].Offset == 0 && end > prefix {
			prefix = end
		}
	}
	return prefix, widest
}()

// PrefixWindow returns the leading-byte count that evaluates every offset-0
// signature. See the detection-window comment above.
func PrefixWindow() int { return prefixWindow }

// MaxWindow returns the byte count the whole signature table needs. See the
// detection-window comment above.
func MaxWindow() int { return maxWindow }

// PrefixUndecided reports whether more bytes could still produce an offset-0
// match: data matches no such signature yet and is a proper prefix of at least
// one. Once it is false, reading further cannot change what Detect says about
// the first PrefixWindow bytes.
func PrefixUndecided(data []byte) bool {
	undecided := false
	for i := range knownMagicSigs {
		sig := &knownMagicSigs[i]
		if sig.Offset != 0 {
			continue
		}
		if bytes.HasPrefix(data, sig.Magic) {
			return false
		}
		if len(data) < len(sig.Magic) && bytes.HasPrefix(sig.Magic, data) {
			undecided = true
		}
	}
	return undecided
}

// Detect examines the first bytes of data and returns the detected file
// signature, or nil if no known signature matches.
func Detect(data []byte) *Sig {
	for i := range knownMagicSigs {
		sig := &knownMagicSigs[i]
		end := sig.Offset + len(sig.Magic)
		if len(data) < end {
			continue
		}
		match := true
		for j, b := range sig.Magic {
			if data[sig.Offset+j] != b {
				match = false
				break
			}
		}
		if match {
			return sig
		}
	}
	return nil
}

// expectedCTForMagic maps magic signature types to the media type prefixes that
// are considered legitimate (not a polyglot disguise), besides
// genericBinaryTypes, which every signature accepts.
var expectedCTForMagic = map[string][]string{
	"PE": {
		"application/x-dosexec", "application/x-msdownload", "application/x-msdos-program",
		"application/vnd.microsoft.portable-executable",
	},
	"ELF": {"application/x-executable", "application/x-elf"},
	"ZIP": {
		"application/zip", "application/x-zip", "application/java-archive", "application/vnd.openxmlformats",
		// Formats that ARE a ZIP file. Macro-enabled Office
		// (application/vnd.ms-*.macroEnabled) is deliberately absent: it is a
		// common malware carrier and stays refused.
		"application/epub+zip", "application/vnd.android.package-archive", "application/vnd.oasis.opendocument", "application/vnd.apple.pkpass",
		"application/x-xpinstall",
	},
	"ZIP-empty": {"application/zip", "application/x-zip", "application/java-archive", "application/vnd.openxmlformats"},
	"RAR":       {"application/x-rar", "application/vnd.rar"},
	"7Z":        {"application/x-7z"},
	"Script":    {"text/", "application/x-sh"},
	"XZ":        {"application/x-xz", "application/x-tar"},
	"Z-LZW":     {"application/x-compress"},
	"ISO9660":   {"application/x-iso9660-image"},
}

// compressionMagicTypes are signature types that double as HTTP Content-Encoding
// formats. When the body hasn't been decompressed, their magic bytes are
// expected and should not trigger polyglot detection for web content types.
// The Docker and OCI entries are the container image layer types.
var compressionMagicTypes = map[string][]string{
	"GZIP": {
		"application/gzip", "application/x-gzip",
		// A .tar.gz is commonly labelled as the tar inside it.
		"application/x-tar", "application/x-gtar", "application/x-compressed-tar", "application/x-tgz",
		"application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
		"application/vnd.docker.image.rootfs.diff.tar.gzip", "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
	},
	"ZSTD": {
		"application/zstd", "application/x-zstd",
		"application/vnd.oci.image.layer.v1.tar+zstd", "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
		"application/vnd.docker.image.rootfs.diff.tar.zstd",
	},
	"BZIP2": {"application/x-bzip2", "application/x-tar"},
}

// CheckVsContentType detects polyglot files by comparing the Content-Type
// header against the actual content's magic bytes. Returns a non-empty reason
// when a mismatch indicates a potentially disguised file (e.g., a PE served as
// image/png).
func CheckVsContentType(data []byte, contentType string) string {
	sig := Detect(data)
	if sig == nil {
		return ""
	}

	mt := MediaType(contentType)
	if hasAnyPrefix(mt, genericBinaryTypes) || hasAnyPrefix(mt, expectedCTForMagic[sig.Type]) {
		return ""
	}
	// Compression types also exempt web content, for HTTP Content-Encoding.
	if accepted, ok := compressionMagicTypes[sig.Type]; ok &&
		(hasAnyPrefix(mt, accepted) || isHTTPCompressedWebContent(mt)) {
		return ""
	}

	return "magic:" + sig.Type + " disguised as " + strings.ToLower(contentType)
}
