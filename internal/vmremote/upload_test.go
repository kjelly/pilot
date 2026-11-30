package vmremote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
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

// runUploadScript runs uploadScript under /bin/sh in a fresh remote dir with
// the first n bytes of data on stdin (n < 0: all of it): what the remote shell
// sees when sshd closes the session's stdin after the client was killed or the
// connection dropped. A real shell and the script as the client builds it.
func runUploadScript(t *testing.T, data []byte, n int, sum string) (dir, final, tmp, stderr string, err error) {
	t.Helper()
	dir = t.TempDir()
	final = filepath.Join(dir, "bin", "pilot-"+sum)
	tmp = filepath.Join(dir, "bin", ".pilot-upload-"+sum[:12]+"-0011223344556677")
	if n < 0 || n > len(data) {
		n = len(data)
	}
	script := uploadScript(dir, tmp, final, sum)
	if strings.Contains(script, "'") {
		t.Fatalf("the upload script has a single quote: %s", script)
	}
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Stdin = bytes.NewReader(data[:n])
	var errb bytes.Buffer
	cmd.Stderr = &errb
	err = cmd.Run()
	return dir, final, tmp, errb.String(), err
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestUploadScriptPublishesOnlyAWholeFile: a complete stream is published
// (mode 0755, right digest); a cut stream, or one with another digest, leaves
// nothing at the final name and no temporary file, and the script fails with
// a message. cat exits 0 on the cut stream: only the digest check tells.
func TestUploadScriptPublishesOnlyAWholeFile(t *testing.T) {
	data := bytes.Repeat([]byte("pilot-worker-binary-0123456789"), 40000) // ~1.2 MB
	sum := sha256Hex(data)

	t.Run("complete", func(t *testing.T) {
		_, final, tmp, stderr, err := runUploadScript(t, data, -1, sum)
		if err != nil {
			t.Fatalf("a complete upload failed: %v %s", err, stderr)
		}
		got, rerr := os.ReadFile(final)
		if rerr != nil || sha256Hex(got) != sum {
			t.Fatalf("the published file: %v (%d bytes)", rerr, len(got))
		}
		if fi, _ := os.Stat(final); fi.Mode().Perm() != 0o755 {
			t.Errorf("mode = %v, want 0755", fi.Mode().Perm())
		}
		if _, err := os.Stat(tmp); !os.IsNotExist(err) {
			t.Errorf("the temporary file is still there: %v", err)
		}
	})
	for name, n := range map[string]int{"cut mid-stream": 100000, "cut at once": 0, "one byte short": len(data) - 1} {
		t.Run(name, func(t *testing.T) {
			dir, final, tmp, stderr, err := runUploadScript(t, data, n, sum)
			if err == nil {
				t.Errorf("a stream cut after %d of %d bytes was reported as uploaded", n, len(data))
			}
			if fi, serr := os.Stat(final); serr == nil {
				t.Errorf("the final name holds a file of %d bytes (want nothing; the stream had %d of %d)", fi.Size(), n, len(data))
			}
			if _, serr := os.Stat(tmp); !os.IsNotExist(serr) {
				t.Errorf("the temporary file is still there: %v", serr)
			}
			if !strings.Contains(stderr, "the upload was not published") {
				t.Errorf("no message says why: %q", stderr)
			}
			if entries, _ := os.ReadDir(filepath.Join(dir, "bin")); len(entries) != 0 {
				t.Errorf("bin holds %v, want it empty", entries)
			}
		})
	}
	t.Run("another digest", func(t *testing.T) {
		_, final, tmp, _, err := runUploadScript(t, data, -1, sha256Hex([]byte("something else")))
		if err == nil {
			t.Error("a file with the wrong digest was reported as uploaded")
		}
		if _, serr := os.Stat(final); serr == nil {
			t.Error("a file with the wrong digest was published")
		}
		if _, serr := os.Stat(tmp); !os.IsNotExist(serr) {
			t.Errorf("the temporary file is still there: %v", serr)
		}
	})
}

// cuttingSSH is a fake ssh that gives the remote command only the first
// FAKE_CUT bytes of stdin when it is an upload (`cat >`): what sshd does when
// the client is killed mid-stream.
const cuttingSSH = `#!/bin/sh
while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
case "$*" in
*"cat > "*) head -c "$FAKE_CUT" | /bin/sh -c "$*" ;;
*) exec /bin/sh -c "$*" ;;
esac
`

// TestEnsureWorkerUploadCutShortPublishesNothing: through the client, a
// stream cut after a few bytes fails the preparation, and the remote has no
// worker at the final path and no partial file; the next run, with the stream
// whole, uploads and completes.
func TestEnsureWorkerUploadCutShortPublishesNothing(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	sum := testBinaryDigest(t)
	final := filepath.Join(e.dir, "bin", "pilot-"+sum)
	whole := e.client.SSH
	cut := filepath.Join(filepath.Dir(whole), "ssh-cut")
	if err := os.WriteFile(cut, []byte(cuttingSSH), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_CUT", "4096")
	e.client.SSH = cut
	err := e.client.EnsureWorker(context.Background())
	if err == nil || !strings.Contains(err.Error(), "upload this pilot binary") {
		t.Fatalf("a cut upload: %v", err)
	}
	if fi, serr := os.Stat(final); serr == nil {
		t.Fatalf("the final worker path holds %d bytes after a cut upload", fi.Size())
	}
	if entries, _ := os.ReadDir(filepath.Join(e.dir, "bin")); len(entries) != 0 {
		t.Fatalf("bin holds %v after a cut upload", entries)
	}
	if e.client.worker != "" {
		t.Fatal("a failed upload was kept as a ready worker")
	}
	e.client.SSH = whole
	if err := e.client.EnsureWorker(context.Background()); err != nil {
		t.Fatalf("the next run: %v", err)
	}
	if got, err := fileSHA256(final); err != nil || got != sum {
		t.Fatalf("the worker after the next run: %q %v", got, err)
	}
}
