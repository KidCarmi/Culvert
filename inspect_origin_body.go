package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// originReadExpired is a deadline in the past: setting it ends the current and
// every later read on a connection.
var originReadExpired = time.Unix(1, 0)

// h1OriginBody is a response body parsed straight off an inspected tunnel's
// origin connection, whose Close does not download what is left of it.
//
// http.ReadResponse's body reads itself to the end on Close so the connection
// can carry another response. That is right for a response that was delivered
// and wrong for one the proxy gave up on: a user cancelling a download kept the
// proxy fetching the rest of the file, and every block path closes the body
// before it writes the block page, so a blocked large file delayed the page by
// the whole download and a blocked endless stream never got one.
//
// Closing before the end therefore expires the connection's reads first. Every
// outcome that closes early (blocked, failed delivery) also ends the tunnel, so
// the connection has no later response to carry.
//
// One value serves a whole tunnel: HTTP/1.1 has one response in flight at a
// time. HTTP/2 needs none of this, because closing its body resets the stream.
type h1OriginBody struct {
	body  io.ReadCloser
	conn  net.Conn
	ended bool
}

// attach points b at resp's body and installs it there. A response without a
// body is left alone: net/http recognizes http.NoBody by identity.
func (b *h1OriginBody) attach(resp *http.Response) {
	if resp.Body == nil || resp.Body == http.NoBody {
		return
	}
	b.body, b.ended = resp.Body, false
	resp.Body = b
}

func (b *h1OriginBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if errors.Is(err, io.EOF) {
		b.ended = true
	}
	return n, err
}

func (b *h1OriginBody) Close() error {
	if !b.ended {
		b.conn.SetReadDeadline(originReadExpired) //nolint:errcheck // fails only on a closed connection, which has nothing left to read either
	}
	return b.body.Close()
}
