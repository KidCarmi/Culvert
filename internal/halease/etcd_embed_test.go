package halease

// Embedded-etcd integration leg (ADR-0005 S1): runs the SAME conformance
// suite as the Fake against a real single-node etcd embedded in-process —
// so the create_revision-as-epoch mapping, lease expiry, and denial paths
// are exercised by etcd's actual Raft state machine on every CI run, with
// no external infrastructure. go.etcd.io/etcd/server/v3 is a TEST-ONLY
// dependency (the shipped binary links only client/v3, and only once S2
// wires it).

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/server/v3/embed"
)

// startEmbeddedEtcd boots a single-node etcd on 127.0.0.1 ephemeral ports
// with all state under t.TempDir, and tears it down with the test.
func startEmbeddedEtcd(t *testing.T) (clientURL string) {
	t.Helper()
	cfg := embed.NewConfig()
	cfg.Dir = t.TempDir()
	cfg.LogLevel = "fatal" // teardown otherwise logs benign accept-after-close errors

	// Ephemeral ports: bind :0 and read back what the kernel assigned.
	curl := url.URL{Scheme: "http", Host: "127.0.0.1:0"}
	purl := url.URL{Scheme: "http", Host: "127.0.0.1:0"}
	cfg.ListenClientUrls = []url.URL{curl}
	cfg.ListenPeerUrls = []url.URL{purl}
	// Advertise/cluster URLs cannot be :0 — but a single-node cluster only
	// needs them self-consistent, so pin a fixed loopback peer port derived
	// from the test's temp state (etcd validates the initial-cluster map
	// against the advertised peer URL, not the listen URL).
	apurl := url.URL{Scheme: "http", Host: "127.0.0.1:23790"}
	cfg.AdvertisePeerUrls = []url.URL{apurl}
	cfg.ListenPeerUrls = []url.URL{apurl}
	cfg.InitialCluster = fmt.Sprintf("%s=%s", cfg.Name, apurl.String())

	e, err := embed.StartEtcd(cfg)
	if err != nil {
		t.Fatalf("start embedded etcd: %v", err)
	}
	t.Cleanup(e.Close)

	select {
	case <-e.Server.ReadyNotify():
	case <-time.After(30 * time.Second):
		t.Fatal("embedded etcd not ready within 30s")
	}
	return e.Clients[0].Addr().String()
}

func TestEtcd_Conformance_Embedded(t *testing.T) {
	if testing.Short() {
		t.Skip("embedded etcd leg skipped in -short mode")
	}
	clientURL := startEmbeddedEtcd(t)

	p, err := NewEtcd(Config{
		Endpoints: []string{"http://" + clientURL},
		TTL:       2 * time.Second, // shortest practical; the expiry leg waits it out
	})
	if err != nil {
		t.Fatalf("NewEtcd: %v", err)
	}
	defer p.Close() //nolint:errcheck // test cleanup

	testConformance(t, p, func(t *testing.T) {
		// etcd — not the test — is the lease-time authority: wait until the
		// server actually deletes the lease-bound key.
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			st, err := p.Read(context.Background())
			if err == nil && st.Holder == "" {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("lease did not expire within 15s")
	})
}

// TestEtcd_AcquireDenied_RevokesScratchLease pins the cleanup contract: a
// denied Acquire must not leak its pre-granted lease (leaked leases would
// accumulate on every standby retry, ~1 per retry interval, forever).
func TestEtcd_AcquireDenied_RevokesScratchLease(t *testing.T) {
	if testing.Short() {
		t.Skip("embedded etcd leg skipped in -short mode")
	}
	clientURL := startEmbeddedEtcd(t)
	p, err := NewEtcd(Config{Endpoints: []string{"http://" + clientURL}, TTL: 60 * time.Second})
	if err != nil {
		t.Fatalf("NewEtcd: %v", err)
	}
	defer p.Close() //nolint:errcheck // test cleanup

	ctx := context.Background()
	if granted, _, err := p.Acquire(ctx, "cp-a"); err != nil || !granted {
		t.Fatalf("seed acquire = (%v, %v)", granted, err)
	}
	before := countLeases(t, p)
	for i := 0; i < 5; i++ {
		if granted, _, err := p.Acquire(ctx, "cp-b"); err != nil || granted {
			t.Fatalf("denied acquire #%d = (%v, %v)", i, granted, err)
		}
	}
	after := countLeases(t, p)
	if after > before {
		t.Fatalf("denied Acquires leaked leases: %d -> %d", before, after)
	}
}

func countLeases(t *testing.T, p *Etcd) int {
	t.Helper()
	resp, err := p.cli.Leases(context.Background())
	if err != nil {
		t.Fatalf("list leases: %v", err)
	}
	return len(resp.Leases)
}

// The history suite against a real etcd: the previous epoch is the history
// put's mod revision, which equals the earlier grant's create revision.
func TestEtcd_History_Embedded(t *testing.T) {
	if testing.Short() {
		t.Skip("embedded etcd leg skipped in -short mode")
	}
	clientURL := startEmbeddedEtcd(t)
	p, err := NewEtcd(Config{Endpoints: []string{"http://" + clientURL}, TTL: 2 * time.Second})
	if err != nil {
		t.Fatalf("NewEtcd: %v", err)
	}
	defer p.Close() //nolint:errcheck // test cleanup
	testHistory(t, p, func(t *testing.T) {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			st, err := p.Read(context.Background())
			if err == nil && st.Holder == "" {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("lease did not expire within 15s")
	})

	// A history value this package did not write is reported malformed,
	// with the epoch of the write that stored it.
	ctx := context.Background()
	put, err := p.cli.Put(ctx, historyKey, "junk")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		granted, _, prev, err := p.AcquireNoting(ctx, "cp-z", "l")
		if err != nil {
			t.Fatal(err)
		}
		if granted {
			if want := (Previous{Found: true, Epoch: put.Header.Revision, Malformed: true}); prev != want {
				t.Fatalf("previous = %+v, want %+v", prev, want)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("lease did not lapse")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// An etcd role granted the lease key alone was enough before the history key
// existed. Such a deployment must keep electing a leader: the acquire falls
// back to the lease key alone and reports the history unrecorded. Once the
// role covers the prefix, grants are recorded again.
func TestEtcd_History_RoleOnTheLeaseKeyAlone_Embedded(t *testing.T) {
	if testing.Short() {
		t.Skip("embedded etcd leg skipped in -short mode")
	}
	ctx := context.Background()
	clientURL := startEmbeddedEtcd(t)
	endpoints := []string{"http://" + clientURL}
	admin, err := clientv3.New(clientv3.Config{Endpoints: endpoints, DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close() //nolint:errcheck // test cleanup
	must := func(_ any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(admin.RoleAdd(ctx, "root"))
	must(admin.UserAdd(ctx, "root", "root-pw"))
	must(admin.UserGrantRole(ctx, "root", "root"))
	must(admin.RoleAdd(ctx, "culvert"))
	must(admin.RoleGrantPermission(ctx, "culvert", leaderKey, "", clientv3.PermissionType(clientv3.PermReadWrite)))
	must(admin.UserAdd(ctx, "culvert", "culvert-pw"))
	must(admin.UserGrantRole(ctx, "culvert", "culvert"))
	must(admin.AuthEnable(ctx))

	root, err := clientv3.New(clientv3.Config{Endpoints: endpoints, DialTimeout: 5 * time.Second, Username: "root", Password: "root-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close() //nolint:errcheck // test cleanup
	cli, err := clientv3.New(clientv3.Config{Endpoints: endpoints, DialTimeout: 5 * time.Second, Username: "culvert", Password: "culvert-pw"})
	if err != nil {
		t.Fatal(err)
	}
	// The production default TTL (10s), not a short one: this test checks
	// role permissions, never expiry (release revokes from the admin side).
	// With a 2s lease, a race-instrumented runner under load can let the
	// grant lapse between AcquireNoting and Renew, and the renew fails.
	p := &Etcd{cli: cli, ttl: 10}
	defer p.Close() //nolint:errcheck // test cleanup

	// release ends p's grant from the admin side.
	release := func() {
		t.Helper()
		p.mu.Lock()
		id := p.leaseID
		p.mu.Unlock()
		must(root.Revoke(ctx, id))
	}

	granted, st, prev, err := p.AcquireNoting(ctx, "cp-a", "l1")
	if err != nil || !granted || st.Holder != "cp-a" {
		t.Fatalf("a role on the lease key alone lost leadership: granted %v %+v err %v", granted, st, err)
	}
	if prev != (Previous{Unrecorded: true}) {
		t.Fatalf("previous = %+v, want unrecorded", prev)
	}
	if ok, _, err := p.Renew(ctx, "cp-a", st.Epoch); err != nil || !ok {
		t.Fatalf("the fallback grant does not renew: %v %v", ok, err)
	}
	if r, err := root.Get(ctx, historyKey); err != nil || r.Count != 0 {
		t.Fatalf("the fallback wrote the history key (or the read failed: %v)", err)
	}

	// The role now covers the prefix: grants are recorded.
	must(root.RoleGrantPermission(ctx, "culvert", leaderKey, clientv3.GetPrefixRangeEnd(leaderKey), clientv3.PermissionType(clientv3.PermReadWrite)))
	release()
	granted, st, prev, err = p.AcquireNoting(ctx, "cp-b", "l2")
	if err != nil || !granted || prev != (Previous{}) {
		t.Fatalf("first recorded grant: granted %v prev %+v err %v", granted, prev, err)
	}
	release()
	granted, _, prev, err = p.AcquireNoting(ctx, "cp-c", "l3")
	if err != nil || !granted || prev != (Previous{Found: true, Holder: "cp-b", Note: "l2", Epoch: st.Epoch}) {
		t.Fatalf("second recorded grant: granted %v prev %+v err %v", granted, prev, err)
	}
}
