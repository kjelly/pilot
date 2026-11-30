package vmremote

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func countLines(t *testing.T, path, substr string) int {
	t.Helper()
	n := 0
	for _, l := range lines(t, path) {
		if strings.Contains(l, substr) {
			n++
		}
	}
	return n
}

// TestEnsureWorkerUploads covers the three states of the remote binary:
// absent (uploaded), present with the same digest (kept), present with
// another digest (replaced).
func TestEnsureWorkerUploads(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	sum := testBinaryDigest(t)
	final := filepath.Join(e.dir, "bin", "pilot-"+sum)

	if got := e.client.WorkerSHA256(); got != "" {
		t.Fatalf("worker digest before EnsureWorker = %q", got)
	}
	if err := e.client.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.client.WorkerSHA256(); got != sum {
		t.Fatalf("worker digest = %q, want %s", got, sum)
	}
	if got, err := fileSHA256(final); err != nil || got != sum {
		t.Fatalf("uploaded digest %q (%v), want %s", got, err, sum)
	}
	if fi, err := os.Stat(final); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("uploaded mode: %v %v", fi.Mode(), err)
	}
	if n := countLines(t, e.sshLog, "cat > "); n != 1 {
		t.Fatalf("%d uploads, want 1", n)
	}
	if n := countLines(t, e.sshLog, final+" version"); n != 1 {
		t.Fatalf("the uploaded worker was probed %d times, want 1", n)
	}
	entries, _ := os.ReadDir(filepath.Join(e.dir, "bin"))
	if len(entries) != 1 {
		t.Fatalf("bin holds %v, want only the worker", entries)
	}

	// Present with the same digest: a new client does not upload again.
	again := &Client{Remote: e.client.Remote, SSH: e.client.SSH, Stderr: e.stderr}
	if err := again.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := countLines(t, e.sshLog, "cat > "); n != 1 {
		t.Fatalf("a present worker was uploaded again (%d uploads)", n)
	}

	// Present with another digest: replaced.
	// The binary was just executed by the version probe, so it cannot be
	// opened for writing (ETXTBSY); replace it by renaming a new file over it.
	corrupt := filepath.Join(filepath.Dir(final), ".corrupt-replacement")
	if err := os.WriteFile(corrupt, []byte("truncated"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(corrupt, final); err != nil {
		t.Fatal(err)
	}
	third := &Client{Remote: e.client.Remote, SSH: e.client.SSH, Stderr: e.stderr}
	if err := third.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := fileSHA256(final); got != sum {
		t.Fatalf("a corrupt worker was kept: %s", got)
	}
	if n := countLines(t, e.sshLog, "cat > "); n != 2 {
		t.Fatalf("%d uploads, want 2", n)
	}
}

// TestEnsureWorkerResolvesTheRemoteHome: without remote_data_dir the data
// dir is under the remote $HOME.
func TestEnsureWorkerResolvesTheRemoteHome(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	home := t.TempDir()
	t.Setenv("HOME", home)
	e.client.Remote.RemoteDataDir = ""
	if err := e.client.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := home + "/.local/share/pilot-remote"; e.client.dataDir != want {
		t.Fatalf("data dir = %q, want %q", e.client.dataDir, want)
	}
	if _, err := os.Stat(filepath.Join(home, ".local/share/pilot-remote/bin/pilot-"+testBinaryDigest(t))); err != nil {
		t.Fatal(err)
	}

	bad := newRemoteEnv(t, "serve")
	t.Setenv("HOME", "/home/a b")
	bad.client.Remote.RemoteDataDir = ""
	if err := bad.client.EnsureWorker(context.Background()); err == nil || !strings.Contains(err.Error(), "set remote_data_dir") {
		t.Fatalf("a $HOME with a space: %v", err)
	}
}

// TestEnsureWorkerRefusesAnotherPlatform: the worker is this binary, so a
// remote of another architecture is refused before anything is uploaded.
func TestEnsureWorkerRefusesAnotherPlatform(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	shim := t.TempDir()
	if err := os.WriteFile(filepath.Join(shim, "uname"), []byte("#!/bin/sh\necho Linux aarch64\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shim+":"+os.Getenv("PATH"))
	err := e.client.EnsureWorker(context.Background())
	if err == nil || !strings.Contains(err.Error(), `the remote host is "Linux aarch64"`) {
		t.Fatalf("err = %v", err)
	}
	if n := countLines(t, e.sshLog, "cat > "); n != 0 {
		t.Fatalf("uploaded to a remote of another platform")
	}
	if _, err := e.client.Do(context.Background(), OpList, "", nil); err == nil {
		t.Fatal("a request ran without a worker")
	}
}

// TestEnsureWorkerProbesTheUpload: an uploaded binary that cannot start on
// the remote host fails the preparation with its own message.
func TestEnsureWorkerProbesTheUpload(t *testing.T) {
	e := newRemoteEnv(t, "broken-binary")
	err := e.client.EnsureWorker(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the uploaded worker does not run on the remote host") || !strings.Contains(err.Error(), "Exec format error") {
		t.Fatalf("err = %v", err)
	}
	if e.client.worker != "" {
		t.Fatal("a worker that does not run was kept as ready")
	}
}

// TestEnsureWorkerPrunesOldBinaries: binaries of other versions unused for
// a week, and stale partial uploads, are removed after an upload; recent
// ones stay.
func TestEnsureWorkerPrunesOldBinaries(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	bin := filepath.Join(e.dir, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	for name, mtime := range map[string]time.Time{
		"pilot-oldversion":          old,
		"pilot-recentversion":       time.Now().Add(-time.Hour),
		".pilot-upload-abc-1":       time.Now().Add(-2 * time.Hour),
		".pilot-upload-abc-running": time.Now(),
		"unrelated":                 old,
	} {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.client.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	var left []string
	entries, _ := os.ReadDir(bin)
	for _, en := range entries {
		left = append(left, en.Name())
	}
	want := map[string]bool{"pilot-recentversion": true, ".pilot-upload-abc-running": true, "unrelated": true, "pilot-" + testBinaryDigest(t): true}
	if len(left) != len(want) {
		t.Fatalf("left %q, want %v", left, want)
	}
	for _, n := range left {
		if !want[n] {
			t.Fatalf("left %q, want %v", left, want)
		}
	}
}

func TestPlatformMatches(t *testing.T) {
	for _, tc := range []struct {
		uname, goos, goarch string
		want                bool
	}{
		{"Linux x86_64", "linux", "amd64", true},
		{"Linux aarch64", "linux", "arm64", true},
		{"Linux aarch64", "linux", "amd64", false},
		{"Darwin arm64", "linux", "arm64", false},
		{"Linux riscv64", "linux", "riscv64", false},
		{"Linux", "linux", "amd64", false},
		{"", "linux", "amd64", false},
	} {
		if got := platformMatches(tc.uname, tc.goos, tc.goarch); got != tc.want {
			t.Errorf("platformMatches(%q, %s/%s) = %v", tc.uname, tc.goos, tc.goarch, got)
		}
	}
}
