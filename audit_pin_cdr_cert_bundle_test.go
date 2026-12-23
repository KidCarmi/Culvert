package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditPin_CDRCertBundleNamesTheUnreadableFile pins loadCDRCertBundle's
// read-failure returns: whichever of the CA, client certificate or client key
// cannot be read, the error names that file and wraps the underlying
// fs.ErrNotExist, and no bundle is returned.
//
// The client-certificate branch used to be reached only when a background
// CDR reload happened to read a test's certificate directory while it was
// being removed, so the same-SHA equivalence audit saw it covered in one run
// and not the other. This test reaches every branch on purpose.
func TestAuditPin_CDRCertBundleNamesTheUnreadableFile(t *testing.T) {
	cases := []struct {
		name    string
		missing string // which of the three files is absent
		want    string
	}{
		{name: "ca", missing: "ca.pem", want: "cdr certs: read ca:"},
		{name: "client cert", missing: "client.pem", want: "cdr certs: read client cert:"},
		{name: "client key", missing: "client.key", want: "cdr certs: read client key:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			paths := map[string]string{}
			for _, f := range []string{"ca.pem", "client.pem", "client.key"} {
				paths[f] = filepath.Join(dir, f)
				if f == tc.missing {
					continue
				}
				if err := os.WriteFile(paths[f], []byte("-----BEGIN X-----\n"+f+"\n-----END X-----\n"), 0o600); err != nil {
					t.Fatalf("write %s: %v", f, err)
				}
			}

			ca, cert, key, err := loadCDRCertBundle(paths["ca.pem"], paths["client.pem"], paths["client.key"])
			if err == nil {
				t.Fatalf("loadCDRCertBundle with %s missing returned no error", tc.missing)
			}
			if !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("error %q does not name the unreadable file (want prefix %q)", err, tc.want)
			}
			if !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("error %q does not wrap fs.ErrNotExist", err)
			}
			if ca != nil || cert != nil || key != nil {
				t.Fatal("a failed load must not return any part of the bundle")
			}
		})
	}
}
