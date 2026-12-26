package main

// Multi-instance connection pool for the Sluice CDR engine.
//
// Phase 2c single-instance singleton (cdrActiveClientV) is lifted into
// this pool.  Each enrolled Sluice becomes a cdrPooledClient bundling:
//
//   - A live *CDRClient (grpc.ClientConn + stub)
//   - A per-instance circuit breaker
//   - Last-known health response + timestamp
//
// safeCDRSanitize (cdr_proxy.go) calls cdrPickPooledReserved() to get the
// best available instance AND own its half-open probe reservation.  The
// picker ignores clients whose breaker is open and round-robins across the
// rest.  All-open → nil → safeCDRSanitize applies fail-mode.
//
// Every other caller — liveness, status, UI, admin diagnostics — selects
// through Pick() / cdrActiveClient(), which never reserve: a reservation is
// only safe in a caller that records the sanitize outcome or releases it.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/KidCarmi/Sluice/proto/sluicev1"
)

// ─── Pool types ────────────────────────────────────────────────────────────

// cdrPooledClient wraps one enrolled instance's runtime state.
type cdrPooledClient struct {
	Name    string
	Client  *CDRClient
	Breaker *cdrCircuitBreaker

	// Health fields — updated by the poller (cdr_health.go).
	healthMu     sync.RWMutex
	lastHealth   *pb.HealthResponse
	lastHealthAt time.Time
	healthy      atomic.Int32 // 0 or 1

	// profileCap is the effective per-file cap (bytes) reported by Sluice
	// on the selected profile.  Zero means "not yet probed / no cap".
	// Client-side enforcement uses min(cfg cap, profileCap) as a
	// defence-in-depth check so oversize files never hit the wire.
	profileCap atomic.Int64

	// renewInFlight is a single-flight flag for the RenewCert poller.
	// 0 = idle, 1 = renewal running — prevents a flapping poller from
	// double-renewing in a tight window.  Cleared in the defer of the
	// renewal goroutine.
	renewInFlight atomic.Int32
}

// ProfileCap returns the cached per-profile size cap in bytes.  Zero when
// no Health probe has succeeded yet.
func (p *cdrPooledClient) ProfileCap() int64 {
	return p.profileCap.Load()
}

// Healthy reports the poller's latest view.  Lock-free.
func (p *cdrPooledClient) Healthy() bool {
	return p.healthy.Load() == 1
}

// setHealth updates the snapshot atomically.  Used by the poller.
// Also refreshes the cached per-profile size cap from the first profile
// in the response (Sluice v0.1 always surfaces "default" first).
func (p *cdrPooledClient) setHealth(h *pb.HealthResponse) {
	p.healthMu.Lock()
	p.lastHealth = h
	p.lastHealthAt = time.Now()
	p.healthMu.Unlock()
	if h != nil && h.Healthy {
		p.healthy.Store(1)
	} else {
		p.healthy.Store(0)
	}
	// Profile cap: take the cap from the server's default profile.
	// A zero value means "no cap from server" — we keep our own default.
	if h != nil && len(h.Profiles) > 0 && h.Profiles[0] != nil && h.Profiles[0].MaxFileSizeBytes > 0 {
		p.profileCap.Store(h.Profiles[0].MaxFileSizeBytes)
	}
}

// clearHealth marks unhealthy (e.g. after repeated probe failures).
func (p *cdrPooledClient) clearHealth() {
	p.healthMu.Lock()
	p.lastHealth = nil
	p.lastHealthAt = time.Time{}
	p.healthMu.Unlock()
	p.healthy.Store(0)
}

// HealthSnapshot returns a copy of the most recent Health response and its
// timestamp.  Nil response means "no data yet".
func (p *cdrPooledClient) HealthSnapshot() (*pb.HealthResponse, time.Time) {
	p.healthMu.RLock()
	defer p.healthMu.RUnlock()
	return p.lastHealth, p.lastHealthAt
}

// ─── Pool ───────────────────────────────────────────────────────────────────

// cdrClientPool is the process-wide collection of live Sluice clients.
// Rebuilt in full by initCDRClient() each time the registry / config
// changes.  Safe for concurrent access: reads take an RLock, rebuilds
// take the write lock.
type cdrClientPool struct {
	mu      sync.RWMutex
	clients []*cdrPooledClient // in registry order
	rrNext  atomic.Int64       // round-robin cursor
}

// cdrPool is the package-wide pool singleton.
var cdrPool = &cdrClientPool{}

// Len returns the number of clients in the pool (healthy or not).
func (p *cdrClientPool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.clients)
}

// List returns a shallow snapshot of pool members.  Useful for
// observability (/api/cdr/instances) and the health poller.
func (p *cdrClientPool) List() []*cdrPooledClient {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*cdrPooledClient, len(p.clients))
	copy(out, p.clients)
	return out
}

// Get returns the pooled client for an instance name, or nil.
func (p *cdrClientPool) Get(name string) *cdrPooledClient {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, pc := range p.clients {
		if pc.Name == name {
			return pc
		}
	}
	return nil
}

// Pick returns the next available client using round-robin with
// circuit-breaker filtering, WITHOUT reserving a half-open probe.  Returns
// nil when no instance is available.  For liveness, status, UI and admin
// diagnostic callers; the sanitize RPC path uses PickReserved.
//
// Strategy: start from the rr cursor; the first client whose breaker is
// Available() wins.  Advances the cursor before returning so subsequent
// calls on a stable pool spread load.
func (p *cdrClientPool) Pick() *cdrPooledClient {
	pc, _ := p.pick(func(b *cdrCircuitBreaker) (bool, cdrProbeReservation) {
		return b.Available(), cdrProbeReservation{}
	})
	return pc
}

// PickReserved is Pick for the sanitize RPC path: the winning breaker hands
// out a half-open reservation that the caller OWNS and must either report on
// (OnSuccess/OnFailure) or hand back (Release). Only the Sanitize RPC callers
// may reserve (TestCDRBreaker_ReservingCallsOnlyOnTheSanitizePath), and every
// one of them must (TestCDRRPC_EverySanitizeCallOwnsAReservation).
func (p *cdrClientPool) PickReserved() (*cdrPooledClient, cdrProbeReservation) {
	return p.pick((*cdrCircuitBreaker).Reserve)
}

// pick is the shared round-robin walk; sel decides each candidate.
func (p *cdrClientPool) pick(sel func(*cdrCircuitBreaker) (bool, cdrProbeReservation)) (*cdrPooledClient, cdrProbeReservation) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	n := len(p.clients)
	if n == 0 {
		return nil, cdrProbeReservation{}
	}
	// Reserve the starting cursor once so concurrent Pick() calls
	// don't all probe the same client.
	start := int(p.rrNext.Add(1)-1) % n
	if start < 0 {
		start += n
	}
	for i := 0; i < n; i++ {
		candidate := p.clients[(start+i)%n]
		if ok, resv := sel(candidate.Breaker); ok {
			return candidate, resv
		}
	}
	return nil, cdrProbeReservation{}
}

// replace swaps the pool contents atomically.  Old clients NOT in the new
// set are closed to release their connections.  Instances that exist in
// both old and new keep their Breaker state (we don't want a restart /
// reconfig to forget that a Sluice has been misbehaving for minutes).
func (p *cdrClientPool) replace(newClients []*cdrPooledClient) {
	p.mu.Lock()
	old := p.clients
	p.clients = newClients
	p.mu.Unlock()
	// Close old clients that aren't carried over.
	for _, oc := range old {
		carried := false
		for _, nc := range newClients {
			if nc.Client == oc.Client {
				carried = true
				break
			}
		}
		if !carried && oc.Client != nil {
			_ = oc.Client.Close()
		}
	}
}

// shutdown closes every client in the pool and empties it.  Called from
// shutdownCDRClient during graceful shutdown.
func (p *cdrClientPool) shutdown() {
	p.mu.Lock()
	old := p.clients
	p.clients = nil
	p.mu.Unlock()
	for _, pc := range old {
		if pc.Client != nil {
			_ = pc.Client.Close()
		}
	}
}

// ─── Package-level conveniences ────────────────────────────────────────────

// anyAvailable reports whether ANY pooled instance would plausibly admit a
// request, without consuming a half-open probe reservation from any breaker.
// Pick() mutates breaker state; a liveness nil-check must not.
func (p *cdrClientPool) anyAvailable() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, c := range p.clients {
		if c.Breaker.Available() {
			return true
		}
	}
	return false
}

// trippedCount reports how many pooled instances have a breaker that is not
// closed (open, or half-open while it probes recovery). Read-only and
// lock-free on each breaker: it never reserves a half-open probe or advances
// the state machine. Diagnostics uses it to show reduced scanning capacity
// that anyAvailable alone hides while at least one instance still serves.
func (p *cdrClientPool) trippedCount() (tripped, total int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, c := range p.clients {
		if c.Breaker.State() != cbStateClosed {
			tripped++
		}
	}
	return tripped, len(p.clients)
}

// cdrAnyInstanceAvailable is the hot path's non-consuming liveness gate. Use
// it for "is CDR usable at all?"; only the sanitize RPC path reserves
// (cdrPickPooledReserved), because only the caller that issues the RPC can
// report the outcome that releases a half-open reservation.
func cdrAnyInstanceAvailable() bool {
	return cdrPool.anyAvailable()
}

// cdrPickPooledReserved is the proxy hot path's selector: the pool-aware
// client with full per-instance state (profileCap, breaker, health) plus the
// half-open reservation it holds.  Returns nil when no instance is available
// — nil means the request CANNOT be scanned, so the caller must route it
// through cdrUnavailableOutcome (cdr_proxy.go) rather than pass it: that is
// where fail_mode is applied, and a bare pass there is the fail-closed bypass
// cdr_fail_closed_unavailable_test.go pins.  On a non-nil pick the caller must
// record an outcome or Release the reservation on every return path.
func cdrPickPooledReserved() (*cdrPooledClient, cdrProbeReservation) {
	return cdrPool.PickReserved()
}

// cdrPoolInstallSingleForTest registers `c` as the sole pool member
// (named "test") for the duration of a unit test.  Tests should defer
// cdrPool.shutdown() to clean up.  Panics outside test environments.
func cdrPoolInstallSingleForTest(c *CDRClient) {
	pc := &cdrPooledClient{
		Name:    "test",
		Client:  c,
		Breaker: newCDRCircuitBreaker(cdrBreakerConfig{}),
	}
	cdrPool.replace([]*cdrPooledClient{pc})
}

// cdrPoolWritePrometheus emits per-instance pool state for /metrics.
// Called from cdrWritePrometheus in cdr_metrics.go.
func cdrPoolWritePrometheus(w interface {
	WriteString(string) (int, error)
}) {
	cdrPool.mu.RLock()
	defer cdrPool.mu.RUnlock()
	if len(cdrPool.clients) == 0 {
		return
	}
	_, _ = w.WriteString("\n# HELP culvert_cdr_pool_instance_healthy Per-instance health (1 = last Health probe succeeded)\n")
	_, _ = w.WriteString("# TYPE culvert_cdr_pool_instance_healthy gauge\n")
	replacer := promLabelEscaper
	for _, pc := range cdrPool.clients {
		safe := replacer.Replace(pc.Name)
		line := fmt.Sprintf("culvert_cdr_pool_instance_healthy{instance=%q} %d\n", safe, pc.healthy.Load())
		_, _ = w.WriteString(line)
	}
	_, _ = w.WriteString("\n# HELP culvert_cdr_pool_breaker_state Per-instance circuit-breaker state (0=closed, 1=open, 2=half_open)\n")
	_, _ = w.WriteString("# TYPE culvert_cdr_pool_breaker_state gauge\n")
	for _, pc := range cdrPool.clients {
		safe := replacer.Replace(pc.Name)
		line := fmt.Sprintf("culvert_cdr_pool_breaker_state{instance=%q} %d\n", safe, pc.Breaker.State())
		_, _ = w.WriteString(line)
	}
	_, _ = w.WriteString("\n# HELP culvert_cdr_pool_breaker_trips_total Per-instance total Allow() denials while breaker is open\n")
	_, _ = w.WriteString("# TYPE culvert_cdr_pool_breaker_trips_total counter\n")
	for _, pc := range cdrPool.clients {
		safe := replacer.Replace(pc.Name)
		stats := pc.Breaker.Stats()
		line := fmt.Sprintf("culvert_cdr_pool_breaker_trips_total{instance=%q} %d\n", safe, stats.TotalTrips)
		_, _ = w.WriteString(line)
	}
}

// promLabelEscaper reuses the Prometheus exposition-format escape rules
// applied to rule names in metrics.go.
var promLabelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// cdrMarkOutcome reports an instance's outcome to its circuit breaker.
// `isFailure` is the caller's classification (transport / ERROR status
// count; CLEAN / SANITIZED / BLOCKED / UNSUPPORTED / file_too_large
// do NOT count as failures). resv is the reservation the RPC ran under
// (from cdrPickPooledReserved): the breaker drops an outcome whose
// reservation was superseded, so a reclaimed probe's late report cannot
// override the probe that replaced it.
func cdrMarkOutcome(instanceName string, resv cdrProbeReservation, isFailure bool) {
	pc := cdrPool.Get(instanceName)
	if pc == nil {
		return
	}
	if isFailure {
		pc.Breaker.OnFailure(resv)
	} else {
		pc.Breaker.OnSuccess(resv)
	}
}

// ─── Construction from the registry ────────────────────────────────────────

// buildCDRPoolFromRegistry enumerates enrolled instances and dials one
// client per enabled entry.  Returns (pool, firstErr) so a partial pool
// still works while admins investigate broken instances through
// /api/cdr/instances.
func buildCDRPoolFromRegistry(cfg CDRConfig, oldPool []*cdrPooledClient) (pool []*cdrPooledClient, firstErr error) {
	// 2E-C: dial from VALUE snapshots — the fingerprint/rotation fields
	// are mutated by the health poller under the registry lock, so
	// reading them through List()'s live pointers here would race.
	instances := cdrInstances.SnapshotView()
	if len(instances) == 0 {
		return bootstrapPoolFromConfig(cfg)
	}
	for i := range instances {
		inst := instances[i]
		if !inst.IsEnabled() {
			continue
		}
		pc, err := dialEnrolledInstance(inst, cfg, oldPool)
		if err != nil {
			logger.Printf("CDR: pool: skipping %q: %v", sanitizeLog(inst.Name), sanitizeLog(err.Error()))
			if firstErr == nil {
				firstErr = fmt.Errorf("instance %q: %w", inst.Name, err)
			}
			continue
		}
		pool = append(pool, pc)
	}
	if len(pool) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return pool, firstErr
}

// bootstrapPoolFromConfig dials a single anonymous client from
// CDRConfig when no instances are enrolled yet.  Used for the
// pre-enrollment / test path.  Kept separate from the registry loop
// so the main function stays under gocognit.
func bootstrapPoolFromConfig(cfg CDRConfig) ([]*cdrPooledClient, error) {
	if cfg.Endpoint == "" || cfg.ServerFingerprint == "" {
		return nil, errors.New("cdr: no enrolled instances and no cdr.endpoint configured")
	}
	pc, err := dialSingleFromConfig(cfg)
	if err != nil {
		return nil, err
	}
	return []*cdrPooledClient{pc}, nil
}

// dialEnrolledInstance builds one pooled client from a registry entry,
// carrying the circuit-breaker state forward if the instance was
// already in the old pool.
func dialEnrolledInstance(inst CDREnrolledInstance, cfg CDRConfig, oldPool []*cdrPooledClient) (*cdrPooledClient, error) {
	var carriedBreaker *cdrCircuitBreaker
	for _, oc := range oldPool {
		if oc.Name == inst.Name {
			carriedBreaker = oc.Breaker
			break
		}
	}
	ca, cert, keySealed, err := loadCDRCertBundle(inst.CACertPath, inst.ClientCertPath, inst.ClientKeyPath)
	if err != nil {
		return nil, fmt.Errorf("cert load: %w", err)
	}
	clientCfg := CDRClientConfig{
		Endpoint:            inst.Endpoint,
		ServerFingerprintHx: inst.ServerFingerprint,
		CACertPEM:           ca,
		ClientCertPEM:       cert,
		// CHAOS-154: this instance is ENROLLED — the registry records the
		// fingerprint of the credential Sluice issued it — so a missing or
		// emptied client.pem/client.key is a lost credential, not the Enroll
		// bootstrap's legitimate keyless state. Require the identity here so
		// the dial fails closed instead of putting an anonymous client in the
		// pool, which is what a crash during enrollment used to produce.
		RequireClientCert: true,
	}
	// Carry forward an active dual-pin window so the dialled client
	// accepts EITHER fingerprint until the grace window expires.
	// Buildtlsconfig ignores a zero time / empty fingerprint, so
	// unconditionally passing both fields is safe.
	clientCfg.SecondaryFingerprintHx = inst.RotatedFingerprint
	if inst.RotatedFingerprintUntilUnix > 0 {
		clientCfg.SecondaryValidUntil = time.Unix(inst.RotatedFingerprintUntilUnix, 0)
	}
	if cfg.TimeoutSec > 0 {
		clientCfg.Timeout = cdrTimeoutSecDuration(cfg.TimeoutSec)
	}
	if cfg.ChunkSizeKB > 0 {
		clientCfg.ChunkSize = cfg.ChunkSizeKB * 1024
	}
	// The client key stays sealed until NewCDRClient parses it into a
	// tls.Certificate (tls.X509KeyPair) inside the closure; the plaintext is
	// zeroized on return and NewCDRClient retains no reference to the PEM bytes.
	var client *CDRClient
	if derr := keySealed.WithPlaintext(func(key []byte) error {
		clientCfg.ClientKeyPEM = key
		c, e := NewCDRClient(clientCfg)
		if e != nil {
			return e
		}
		client = c
		return nil
	}); derr != nil {
		return nil, fmt.Errorf("dial: %w", derr)
	}
	if carriedBreaker == nil {
		// Seeded from cfg, not the active config: initCDRClient publishes
		// cdrActiveCfg only AFTER this pool is built.
		carriedBreaker = newCDRCircuitBreaker(cdrBreakerConfig{
			PerFileDeadline: cdrConfigPerFileDeadline(cfg),
		})
	}
	return &cdrPooledClient{
		Name:    inst.Name,
		Client:  client,
		Breaker: carriedBreaker,
	}, nil
}

// dialSingleFromConfig builds a single pooled client from CDRConfig
// (pre-enrollment / test bootstrap path).  Name = "default".
func dialSingleFromConfig(cfg CDRConfig) (*cdrPooledClient, error) {
	clientCfg := CDRClientConfig{
		Endpoint:            cfg.Endpoint,
		ServerFingerprintHx: cfg.ServerFingerprint,
	}
	// Timeout/chunk are independent of the certs; set them first so both the
	// keyed and keyless NewCDRClient paths below see them.
	if cfg.TimeoutSec > 0 {
		clientCfg.Timeout = cdrTimeoutSecDuration(cfg.TimeoutSec)
	}
	if cfg.ChunkSizeKB > 0 {
		clientCfg.ChunkSize = cfg.ChunkSizeKB * 1024
	}
	var client *CDRClient
	var err error
	if cfg.CertsDir != "" {
		ca, cert, keySealed, lerr := loadCDRCertBundle(
			cfg.CertsDir+"/ca.pem",
			cfg.CertsDir+"/client.pem",
			cfg.CertsDir+"/client.key",
		)
		if lerr != nil {
			return nil, lerr
		}
		clientCfg.CACertPEM = ca
		clientCfg.ClientCertPEM = cert
		// CHAOS-154: the operator pointed cdr.certs_dir at a credential, so an
		// empty or unreadable one fails closed rather than dialling anonymously.
		// The keyless branch below is the genuine no-credential path and keeps
		// the exception.
		clientCfg.RequireClientCert = true
		// Key stays sealed until NewCDRClient parses it into a tls.Certificate;
		// zeroized on return (see dialEnrolledInstance).
		err = keySealed.WithPlaintext(func(key []byte) error {
			clientCfg.ClientKeyPEM = key
			c, e := NewCDRClient(clientCfg)
			if e != nil {
				return e
			}
			client = c
			return nil
		})
	} else {
		client, err = NewCDRClient(clientCfg)
	}
	if err != nil {
		return nil, err
	}
	return &cdrPooledClient{
		Name:   "default",
		Client: client,
		// Seeded from cfg, not the active config — see dialEnrolledInstance.
		Breaker: newCDRCircuitBreaker(cdrBreakerConfig{
			PerFileDeadline: cdrConfigPerFileDeadline(cfg),
		}),
	}, nil
}
