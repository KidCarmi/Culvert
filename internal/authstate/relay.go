package authstate

import "strings"

// relay.go: the size bound on the post-login return target ("relay") that a
// Store entry retains.
//
// Entries are created by UNAUTHENTICATED requests (see the package comment),
// and each keeps the URL the browser was trying to reach so the callback can
// send it back there. The store caps entries by COUNT and by TTL, but the relay
// is the client's own request target ("http://" + Host + RequestURI on the
// proxy listener, the raw ?relay= value on /auth/select) and neither listener
// sets MaxHeaderBytes, so net/http admits ~1 MiB of it. A count cap on entries
// of attacker-chosen size is not a memory bound: 1000 requests pinned ~1 GiB
// of live heap per store for the full TTL, from one anonymous source. It is
// reachable heap, so the GOMEMLIMIT backstop cannot reclaim it, and the
// fair-share eviction policy does not help because the flooder only ever
// evicts its own (equally large) entries.
//
// The bound goes on RETENTION, not admission. The request is still served and
// the login still starts; only the copy kept for the entry's TTL is limited. A
// relay above the limit is not truncated, because a truncated URL is a
// DIFFERENT URL (and a broken one if it carried a signature); it degrades to
// the origin root of the same destination, or to "" (which the callbacks treat
// as "/"). The caller still validates the value at the callback, exactly as
// before, so this cannot widen what a login may redirect to.

// MaxRelayBytes is the longest relay URL retained verbatim. 8 KiB is the
// request-line ceiling of the mainstream origins (Apache LimitRequestLine
// 8190, nginx large_client_header_buffers 8k), so a longer return target
// names nothing an origin would have answered. It bounds a store's relay
// retention at maxEntries × 8 KiB ≈ 8 MiB.
const MaxRelayBytes = 8192

// maxRelayOriginBytes bounds the scheme://authority prefix kept as the
// fallback: a DNS name is at most 255 octets (RFC 1035 §2.3.4), so anything
// longer cannot name a resolvable destination.
const maxRelayOriginBytes = 512

// BoundRelay returns relay unchanged when it is within MaxRelayBytes. An
// oversized relay is reduced to its http(s) origin root ("https://host/"), or
// to "" when no bounded origin can be read off its front. The result never
// aliases the oversized input.
func BoundRelay(relay string) string {
	if len(relay) <= MaxRelayBytes {
		return relay
	}
	var schemeLen int
	switch {
	case strings.HasPrefix(relay, "http://"):
		schemeLen = len("http://")
	case strings.HasPrefix(relay, "https://"):
		schemeLen = len("https://")
	default:
		return ""
	}
	head := relay[schemeLen : schemeLen+maxRelayOriginBytes]
	end := strings.IndexAny(head, "/?#")
	if end <= 0 {
		// No authority, or one longer than any resolvable name.
		return ""
	}
	// Concatenation copies, so the ~1 MiB backing array is not pinned by the
	// short value that is retained.
	return relay[:schemeLen+end] + "/"
}
