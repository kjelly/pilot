package vmremote

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/config"
)

// TestLiveRemoteWorker runs against a real remote host (spec §7 W5):
//
//	PILOT_VMREMOTE_LIVE_HOST=<ssh alias> \
//	PILOT_VMREMOTE_LIVE_BINARY=<path of a built pilot> \
//	  go test -run TestLiveRemoteWorker ./internal/vmremote/
//
// It uploads the binary as the worker (into the remote $HOME's default data
// dir unless PILOT_VMREMOTE_LIVE_DATA_DIR is set), checks that a second
// client finds it without uploading again, and lists the targets of a name
// prefix nobody uses. It creates no VM and does not touch vm_dir.
func TestLiveRemoteWorker(t *testing.T) {
	host, bin := os.Getenv("PILOT_VMREMOTE_LIVE_HOST"), os.Getenv("PILOT_VMREMOTE_LIVE_BINARY")
	if host == "" || bin == "" {
		t.Skip("set PILOT_VMREMOTE_LIVE_HOST and PILOT_VMREMOTE_LIVE_BINARY to run against a real remote host")
	}
	r := config.ResolvedRemote{ID: "live", SSHHost: host, RemoteDataDir: os.Getenv("PILOT_VMREMOTE_LIVE_DATA_DIR"),
		VMDir: config.DefaultRemoteVMDir, NamePrefix: "pilot-live-test", MaxParallel: 2, RequestTimeout: 5 * time.Minute}
	newClient := func() *Client {
		c := NewClient(r)
		c.Executable = func() (string, error) { return bin, nil }
		return c
	}
	ctx := context.Background()
	c := newClient()
	if err := c.EnsureWorker(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("worker: %s", c.worker)
	resp, err := c.Do(ctx, OpList, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("list: %d targets", len(resp.Targets))

	// A second client finds the same worker by its digest.
	again := newClient()
	if err := again.EnsureWorker(ctx); err != nil || again.worker != c.worker {
		t.Fatalf("second EnsureWorker: %q, %v", again.worker, err)
	}
	// A name nobody created is not_found, not a failure.
	if _, err := again.Do(ctx, OpGet, "pilot-live-test-absent", nil); err == nil {
		t.Fatal("get of an absent target succeeded")
	} else if re, ok := err.(*RemoteError); !ok || re.Kind != KindNotFound {
		t.Fatalf("get of an absent target: %v", err)
	}
}
