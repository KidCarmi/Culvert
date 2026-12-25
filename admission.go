package main

import (
	"net"
	"net/netip"

	"github.com/KidCarmi/Culvert/internal/admission"
)

// Application composition handles; all admission implementation and state live
// in internal/admission. These aliases preserve the local adapter vocabulary.
type IPFilter = admission.IPFilter
type RateLimiter = admission.RateLimiter

var ipf = admission.NewIPFilter()
var rl = admission.NewRateLimiter()

func newIPFilter() *IPFilter                            { return admission.NewIPFilter() }
func newRateLimiter() *RateLimiter                      { return admission.NewRateLimiter() }
func prefixFromIPNet(n *net.IPNet) (netip.Prefix, bool) { return admission.PrefixFromIPNet(n) }

// InvalidIPEntry names an entry a bulk filter mutation skipped.
type InvalidIPEntry = admission.InvalidIPEntry

// validateIPEntry is the admission parse rule for a filter or exemption entry,
// for a handler that must validate a whole request before applying any of it.
func validateIPEntry(entry string) error { return admission.ValidateIPEntry(entry) }

const hotThresholdPct = admission.HotThresholdPercent

// maxExportedHotIPs is the engine's bound on one hot-IP gossip export
// (CHAOS-111), aliased here like hotThresholdPct so main's wire and
// Control-Plane adapters name one number.
const maxExportedHotIPs = admission.MaxExportedHotIPs
