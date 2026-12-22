package rawgrant

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func newLayoutT(t *testing.T, vault, data string) Layout {
	t.Helper()
	l, err := NewLayout(vault, data)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// layoutRig makes a vault with the three files a grant needs, without any
// signing: the reader does not look at what the bytes mean.
func layoutRig(t *testing.T) (Layout, string) {
	t.Helper()
	vault := t.TempDir()
	for rel, content := range map[string]string{
		"mcp-raw/allowed_signers":                     "alice ssh-ed25519 AAAA\n",
		"mcp-raw/grants/" + testGrantID + ".json":     `{"a":1}`,
		"mcp-raw/grants/" + testGrantID + ".json.sig": "SIG",
	} {
		p := filepath.Join(vault, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return newLayoutT(t, vault, t.TempDir()), vault
}

func TestNewLayoutWantsAbsolutePaths(t *testing.T) {
	for _, tc := range [][2]string{{"rel/vault", "/abs/data"}, {"/abs/vault", "rel/data"}, {"", "/abs/data"}} {
		if _, err := NewLayout(tc[0], tc[1]); err == nil {
			t.Errorf("NewLayout(%q, %q) accepted a relative path", tc[0], tc[1])
		}
	}
	l := newLayoutT(t, "/abs/vault", "/abs/data")
	if l.GrantPath(testGrantID) != "/abs/vault/mcp-raw/grants/"+testGrantID+".json" ||
		l.SigPath(testGrantID) != "/abs/vault/mcp-raw/grants/"+testGrantID+".json.sig" ||
		l.SignersPath() != "/abs/vault/mcp-raw/allowed_signers" ||
		l.ClaimPath(testGrantID) != "/abs/data/mcp/raw-claims/"+testGrantID+".json" ||
		l.AuditDir(sessionA) != "/abs/data/mcp/audit/raw/"+sessionA {
		t.Fatalf("layout paths: %s %s %s", l.GrantPath(testGrantID), l.ClaimPath(testGrantID), l.AuditDir(sessionA))
	}
}

func TestReadSourcesReadsTheThreeFiles(t *testing.T) {
	l, _ := layoutRig(t)
	src, err := l.readSources(testGrantID)
	if err != nil {
		t.Fatal(err)
	}
	if string(src.AllowedSigners) != "alice ssh-ed25519 AAAA\n" || string(src.Grant) != `{"a":1}` || string(src.Sig) != "SIG" {
		t.Fatalf("sources = %q %q %q", src.AllowedSigners, src.Grant, src.Sig)
	}
}

func TestReadSourcesRefusals(t *testing.T) {
	grant := "mcp-raw/grants/" + testGrantID + ".json"
	sig := grant + ".sig"
	elsewhere := func(t *testing.T, vault, name, content string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, vault string)
		reason string
	}{
		{"the vault does not exist", func(t *testing.T, v string) { os.RemoveAll(v) }, ReasonNotConfigured},
		{"mcp-raw does not exist", func(t *testing.T, v string) { os.RemoveAll(filepath.Join(v, "mcp-raw")) }, ReasonNotConfigured},
		{"mcp-raw is a symlink to a directory", func(t *testing.T, v string) {
			real := filepath.Join(v, "real-raw")
			mustRename(t, filepath.Join(v, "mcp-raw"), real)
			mustSymlink(t, real, filepath.Join(v, "mcp-raw"))
		}, ReasonNotConfigured},
		{"mcp-raw is a file", func(t *testing.T, v string) {
			os.RemoveAll(filepath.Join(v, "mcp-raw"))
			mustWriteFile(t, filepath.Join(v, "mcp-raw"), nil, 0o644)
		}, ReasonNotConfigured},
		{"allowed_signers is missing", func(t *testing.T, v string) { os.Remove(filepath.Join(v, "mcp-raw/allowed_signers")) }, ReasonNotConfigured},
		{"allowed_signers is empty", func(t *testing.T, v string) {
			mustWriteFile(t, filepath.Join(v, "mcp-raw/allowed_signers"), nil, 0o644)
		}, ReasonNotConfigured},
		{"allowed_signers is blank", func(t *testing.T, v string) {
			mustWriteFile(t, filepath.Join(v, "mcp-raw/allowed_signers"), []byte(" \n\t\n"), 0o644)
		}, ReasonNotConfigured},
		{"allowed_signers is a directory", func(t *testing.T, v string) {
			p := filepath.Join(v, "mcp-raw/allowed_signers")
			os.Remove(p)
			mustMkdir(t, p, 0o755)
		}, ReasonNotConfigured},
		{"allowed_signers is a symlink", func(t *testing.T, v string) {
			p := filepath.Join(v, "mcp-raw/allowed_signers")
			os.Remove(p)
			mustSymlink(t, elsewhere(t, v, "signers", "alice ssh-ed25519 AAAA\n"), p)
		}, ReasonNotConfigured},
		{"allowed_signers is writable by others", func(t *testing.T, v string) { mustChmod(t, filepath.Join(v, "mcp-raw/allowed_signers"), 0o646) }, ReasonNotConfigured},
		{"allowed_signers is writable by the group", func(t *testing.T, v string) { mustChmod(t, filepath.Join(v, "mcp-raw/allowed_signers"), 0o664) }, ReasonNotConfigured},
		{"allowed_signers is too large", func(t *testing.T, v string) {
			mustWriteFile(t, filepath.Join(v, "mcp-raw/allowed_signers"), bytes.Repeat([]byte("a"), maxSignersSize+1), 0o644)
		}, ReasonNotConfigured},
		{"grants/ does not exist", func(t *testing.T, v string) { os.RemoveAll(filepath.Join(v, "mcp-raw/grants")) }, ReasonGrantNotFound},
		{"grants/ is a symlink", func(t *testing.T, v string) {
			real := filepath.Join(v, "real-grants")
			mustRename(t, filepath.Join(v, "mcp-raw/grants"), real)
			mustSymlink(t, real, filepath.Join(v, "mcp-raw/grants"))
		}, ReasonGrantInvalid},
		{"grants/ is a file", func(t *testing.T, v string) {
			os.RemoveAll(filepath.Join(v, "mcp-raw/grants"))
			mustWriteFile(t, filepath.Join(v, "mcp-raw/grants"), nil, 0o644)
		}, ReasonGrantInvalid},
		{"the grant is missing", func(t *testing.T, v string) { os.Remove(filepath.Join(v, grant)) }, ReasonGrantNotFound},
		{"the signature is missing", func(t *testing.T, v string) { os.Remove(filepath.Join(v, sig)) }, ReasonGrantNotFound},
		{"the grant is a symlink", func(t *testing.T, v string) {
			os.Remove(filepath.Join(v, grant))
			mustSymlink(t, elsewhere(t, v, "g.json", `{"a":1}`), filepath.Join(v, grant))
		}, ReasonGrantInvalid},
		{"the signature is a symlink", func(t *testing.T, v string) {
			os.Remove(filepath.Join(v, sig))
			mustSymlink(t, elsewhere(t, v, "g.sig", "SIG"), filepath.Join(v, sig))
		}, ReasonGrantInvalid},
		{"the grant is a dangling symlink", func(t *testing.T, v string) {
			os.Remove(filepath.Join(v, grant))
			mustSymlink(t, filepath.Join(v, "nowhere"), filepath.Join(v, grant))
		}, ReasonGrantInvalid},
		{"the grant is a directory", func(t *testing.T, v string) {
			os.Remove(filepath.Join(v, grant))
			mustMkdir(t, filepath.Join(v, grant), 0o755)
		}, ReasonGrantInvalid},
		{"the grant is writable by others", func(t *testing.T, v string) { mustChmod(t, filepath.Join(v, grant), 0o666) }, ReasonGrantInvalid},
		{"the signature is writable by the group", func(t *testing.T, v string) { mustChmod(t, filepath.Join(v, sig), 0o664) }, ReasonGrantInvalid},
		{"the grant is too large", func(t *testing.T, v string) {
			mustWriteFile(t, filepath.Join(v, grant), bytes.Repeat([]byte("a"), MaxGrantBytes+1), 0o644)
		}, ReasonGrantInvalid},
		{"the signature is too large", func(t *testing.T, v string) {
			mustWriteFile(t, filepath.Join(v, sig), bytes.Repeat([]byte("a"), maxSigSize+1), 0o644)
		}, ReasonGrantInvalid},
		{"the grant is a FIFO", func(t *testing.T, v string) {
			p := filepath.Join(v, grant)
			os.Remove(p)
			if err := syscall.Mkfifo(p, 0o644); err != nil {
				t.Skip("cannot make a FIFO here")
			}
		}, ReasonGrantInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, vault := layoutRig(t)
			tc.mutate(t, vault)
			done := make(chan error, 1)
			go func() { _, err := l.readSources(testGrantID); done <- err }()
			select {
			case err := <-done:
				d := denyOf(t, err, tc.reason)
				if strings.Contains(d.Detail, vault) {
					t.Errorf("the refusal names a path: %q", d.Detail)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("readSources blocked")
			}
		})
	}
}

func TestReadSourcesNeverOpensAnIDThatIsNotAGrantID(t *testing.T) {
	l, vault := layoutRig(t)
	// A file the traversal would reach if the id were joined into a path.
	if err := os.WriteFile(filepath.Join(vault, "mcp-raw", "x.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "../x", "../../x", "x/../" + testGrantID, strings.ToUpper(testGrantID), testGrantID + "0", testGrantID[:31], testGrantID + "\x00", "/" + testGrantID} {
		_, err := l.readSources(id)
		wantDeny(t, err, ReasonGrantInvalid)
	}
}

func TestDescribeIOErrorSaysWhatToFixWithoutAPath(t *testing.T) {
	perm := &fs.PathError{Op: "open", Path: "/secret/vault/path", Err: fs.ErrPermission}
	got := describeIOError(perm)
	if !strings.Contains(got, "owned by root") || strings.Contains(got, "/secret/vault/path") {
		t.Errorf("permission: %q", got)
	}
	if got := describeIOError(&fs.PathError{Op: "open", Path: "/secret/vault/path", Err: fs.ErrNotExist}); got != "does not exist" {
		t.Errorf("not exist: %q", got)
	}
	other := describeIOError(&fs.PathError{Op: "read", Path: "/secret/vault/path", Err: syscall.EIO})
	if strings.Contains(other, "/secret/vault/path") {
		t.Errorf("other: %q", other)
	}
	if describeIOError(errors.New("plain")) != "plain" {
		t.Error("plain error")
	}
}
