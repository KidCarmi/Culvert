package uitls

// Deterministic gates for the AWS IMDSv2 path and the empty-body branch of
// queryMetadataEndpoint.
//
// These branches were previously reached only through SelfSigned/collectSANs,
// which probe the REAL link-local metadata service at 169.254.169.254. On a CI
// runner that service exists and answers differently from run to run, so the
// coverage of these blocks was an environment outcome and flipped the
// sharded-vs-unsharded coverage audit. Here the metadata service is an
// in-process RoundTripper behind the client queryAWSMetadata already takes:
// nothing is dialled.

import (
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeIMDS is an in-process http.RoundTripper standing in for the instance
// metadata service. It records every request and answers from the handler.
type fakeIMDS struct {
	t       *testing.T
	handler func(r *http.Request) (status int, body string)

	mu   sync.Mutex
	seen []string // "METHOD path token=<X-aws-ec2-metadata-token>"
}

func (f *fakeIMDS) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "169.254.169.254" {
		f.t.Errorf("request to %q; only the link-local metadata address is expected", r.URL.Host)
	}
	f.mu.Lock()
	f.seen = append(f.seen, r.Method+" "+r.URL.Path+" token="+r.Header.Get("X-aws-ec2-metadata-token"))
	f.mu.Unlock()
	status, body := f.handler(r)
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func (f *fakeIMDS) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

const (
	imdsTokenPath = "/latest/api/token" // #nosec G101 -- not a credential; IMDS session endpoint path
	imdsIPPath    = "/latest/meta-data/public-ipv4"
)

// TestQueryAWSMetadata_IMDSv2SessionIsUsedAndWins pins the IMDSv2 branch: a
// session token is obtained by PUT, presented on the GET, and its answer is
// returned without falling back to the unauthenticated IMDSv1 request.
func TestQueryAWSMetadata_IMDSv2SessionIsUsedAndWins(t *testing.T) {
	imds := &fakeIMDS{t: t, handler: func(r *http.Request) (int, string) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == imdsTokenPath:
			return http.StatusOK, "tok-v2\n"
		case r.Method == http.MethodGet && r.URL.Path == imdsIPPath && r.Header.Get("X-aws-ec2-metadata-token") == "tok-v2":
			return http.StatusOK, "203.0.113.7\n"
		default:
			return http.StatusUnauthorized, ""
		}
	}}

	ip := queryAWSMetadata(&http.Client{Transport: imds})
	if !ip.Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("queryAWSMetadata = %v; want 203.0.113.7 from the IMDSv2 session request", ip)
	}
	want := []string{"PUT " + imdsTokenPath + " token=", "GET " + imdsIPPath + " token=tok-v2"}
	if got := imds.requests(); !slices.Equal(got, want) {
		t.Errorf("requests = %q; want %q — an IMDSv2 success must not also issue an IMDSv1 request", got, want)
	}
}

// TestQueryAWSMetadata_IMDSv2UnusableAnswerFallsBackToIMDSv1 pins the other
// exit from the IMDSv2 branch: the session is granted but the tokened GET
// yields no IP, so the client must still try IMDSv1 rather than give up.
func TestQueryAWSMetadata_IMDSv2UnusableAnswerFallsBackToIMDSv1(t *testing.T) {
	imds := &fakeIMDS{t: t, handler: func(r *http.Request) (int, string) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == imdsTokenPath:
			return http.StatusOK, "tok-v2"
		case r.URL.Path == imdsIPPath && r.Header.Get("X-aws-ec2-metadata-token") != "":
			return http.StatusOK, "not-an-ip"
		case r.URL.Path == imdsIPPath:
			return http.StatusOK, "198.51.100.9"
		default:
			return http.StatusNotFound, ""
		}
	}}

	ip := queryAWSMetadata(&http.Client{Transport: imds})
	if !ip.Equal(net.ParseIP("198.51.100.9")) {
		t.Fatalf("queryAWSMetadata = %v; want the IMDSv1 fallback answer 198.51.100.9", ip)
	}
	want := []string{
		"PUT " + imdsTokenPath + " token=",
		"GET " + imdsIPPath + " token=tok-v2",
		"GET " + imdsIPPath + " token=",
	}
	if got := imds.requests(); !slices.Equal(got, want) {
		t.Errorf("requests = %q; want %q", got, want)
	}
}

// TestQueryMetadataEndpoint_BlankBodyIsNoIP pins the empty-answer branch: a
// 200 whose body is only whitespace (an instance with no public IP assigned)
// yields nil, not a parse of the empty string.
func TestQueryMetadataEndpoint_BlankBodyIsNoIP(t *testing.T) {
	imds := &fakeIMDS{t: t, handler: func(*http.Request) (int, string) { return http.StatusOK, " \r\n\t" }}
	ep := cloudMetadataEndpoint{name: "AWS", url: "http://169.254.169.254" + imdsIPPath}
	if ip := queryMetadataEndpoint(&http.Client{Transport: imds}, ep); ip != nil {
		t.Fatalf("queryMetadataEndpoint on a blank 200 = %v; want nil", ip)
	}
	if got := imds.requests(); len(got) != 1 {
		t.Errorf("requests = %q; want exactly one GET", got)
	}
}
