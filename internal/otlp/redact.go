package otlp

import (
	"errors"
	"fmt"
	"net/url"
)

// A collector URL can carry its credential in userinfo, path or query, and the
// process log is read by people and systems that may not have it.

// errInvalidEndpoint does not quote the endpoint, for the same reason.
var errInvalidEndpoint = errors.New("invalid OTLP endpoint URL")

// logOrigin is the part of a collector URL that is safe to log.
func logOrigin(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "(unreadable endpoint)"
	}
	return u.Scheme + "://" + u.Host
}

// withoutURL drops the request URL net/http quotes in its errors (it masks only
// a userinfo password). The operation and the cause are kept, and errors.Is
// still sees the cause.
func withoutURL(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		return fmt.Errorf("%s: %w", uerr.Op, uerr.Err)
	}
	return err
}
