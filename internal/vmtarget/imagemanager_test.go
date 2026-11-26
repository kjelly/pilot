package vmtarget

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureStdout runs fn with os.Stdout redirected and returns what fn wrote
// to it.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() { os.Stdout = saved }()
	fn()
	os.Stdout = saved
	_ = w.Close()
	return <-done
}

// fakeOSImage registers an OS alias whose cloud image a local HTTP server
// serves, so PrepareBaseImage takes its download branch without the network.
func fakeOSImage(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fake cloud image"))
	}))
	t.Cleanup(srv.Close)
	const alias = "pilot-test-image"
	DefaultOSImages[alias] = srv.URL + "/image.qcow2"
	t.Cleanup(func() { delete(DefaultOSImages, alias) })
	return alias
}

// pathWithVirtCustomize makes PATH hold only a virt-customize shim with the
// given body, or no virt-customize at all when body is empty.
func pathWithVirtCustomize(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	if body != "" {
		if err := os.WriteFile(filepath.Join(dir, "virt-customize"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

// TestPrepareBaseImage_ProgressGoesToItsWriter: every branch of the image
// preparation writes its progress, and virt-customize's own stdout, to the
// manager's progress writer and nothing to os.Stdout. A remote vm-target
// worker depends on it: its stdout is the JSON response and one stray line
// corrupts it (remote vm-target spec §4.4).
func TestPrepareBaseImage_ProgressGoesToItsWriter(t *testing.T) {
	for _, tc := range []struct {
		name, virtCustomize string
		golden              bool
		want                []string
	}{
		{name: "no virt-customize", want: []string{"▶ downloading official cloud image for pilot-test-image", "✓ Download complete.", "'virt-customize' not found in PATH"}},
		{name: "virt-customize succeeds", virtCustomize: "echo virt-customize-stdout-line; exit 0", golden: true,
			want: []string{"▶ customizing pilot-test-image", "▶ running virt-customize", "virt-customize-stdout-line", "✓ Golden image customized successfully."}},
		{name: "virt-customize fails", virtCustomize: "echo virt-customize-stdout-line; exit 1",
			want: []string{"virt-customize-stdout-line", "warning: virt-customize failed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := newTestManager(t, happyVirsh)
			alias := fakeOSImage(t)
			pathWithVirtCustomize(t, tc.virtCustomize)
			var progress bytes.Buffer
			m.SetProgress(&progress)
			var got string
			var err error
			stdout := captureStdout(t, func() { got, err = m.PrepareBaseImage(context.Background(), alias) })
			if err != nil {
				t.Fatalf("PrepareBaseImage: %v", err)
			}
			if stdout != "" {
				t.Fatalf("PrepareBaseImage wrote to os.Stdout:\n%s", stdout)
			}
			for _, w := range tc.want {
				if !strings.Contains(progress.String(), w) {
					t.Errorf("progress is missing %q:\n%s", w, progress.String())
				}
			}
			if wantSuffix := map[bool]string{true: "-golden.qcow2", false: "-raw.qcow2"}[tc.golden]; !strings.HasSuffix(got, wantSuffix) {
				t.Errorf("image = %q, want a path ending in %s", got, wantSuffix)
			}
		})
	}
}

// TestPrepareBaseImage_DefaultProgressIsStdout: without SetProgress (or after
// SetProgress(nil)) the CLI keeps printing its progress to stdout as before.
func TestPrepareBaseImage_DefaultProgressIsStdout(t *testing.T) {
	m, _ := newTestManager(t, happyVirsh)
	alias := fakeOSImage(t)
	pathWithVirtCustomize(t, "")
	m.SetProgress(io.Discard)
	m.SetProgress(nil)
	var err error
	stdout := captureStdout(t, func() { _, err = m.PrepareBaseImage(context.Background(), alias) })
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"▶ downloading official cloud image for pilot-test-image...\n", "✓ Download complete.\n", "warning: 'virt-customize' not found in PATH."} {
		if !strings.Contains(stdout, w) {
			t.Errorf("stdout is missing %q:\n%s", w, stdout)
		}
	}
}

// TestPrepareBaseImage_UnreadableRawImageFallsBack: libvirt takes over the
// raw image once a domain uses it as its backing file (libvirt-qemu, 0600,
// seen on the acceptance host). Without a golden image, the next Up must
// still get the raw image instead of failing on the copy that builds one.
func TestPrepareBaseImage_UnreadableRawImageFallsBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 file")
	}
	m, _ := newTestManager(t, happyVirsh)
	alias := fakeOSImage(t)
	pathWithVirtCustomize(t, "echo should-not-run; exit 0")
	raw := filepath.Join(m.vmDir, "images", alias+"-raw.qcow2")
	if err := os.MkdirAll(filepath.Dir(raw), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(raw, []byte("taken over by libvirt"), 0o000); err != nil {
		t.Fatal(err)
	}
	var progress bytes.Buffer
	m.SetProgress(&progress)
	got, err := m.PrepareBaseImage(context.Background(), alias)
	if err != nil || got != raw {
		t.Fatalf("PrepareBaseImage = %q, %v; want the raw image %s", got, err, raw)
	}
	if !strings.Contains(progress.String(), "cannot copy") || strings.Contains(progress.String(), "should-not-run") {
		t.Fatalf("progress:\n%s", progress.String())
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(raw), alias+"-golden.qcow2.tmp")); !os.IsNotExist(err) {
		t.Fatalf("a partial golden image was left: %v", err)
	}
}
