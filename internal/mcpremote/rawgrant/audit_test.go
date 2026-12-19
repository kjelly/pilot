package rawgrant

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDirAuditWriterWritesPrivateExclusiveFiles(t *testing.T) {
	l := newLayoutT(t, t.TempDir(), t.TempDir())
	w, err := NewDirAuditWriter(l, sessionA)
	if err != nil {
		t.Fatal(err)
	}
	defer closeOrFail(t, w)
	dir := l.AuditDir(sessionA)
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("audit dir: %v %v", info, err)
	}
	for _, parent := range []string{filepath.Join(l.data, "mcp"), filepath.Join(l.data, "mcp", "audit"), l.AuditRoot()} {
		if info, err := os.Stat(parent); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v %v", parent, info, err)
		}
	}
	if err := w.WriteEvent("000001-session_start.json", []byte("first\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "000001-session_start.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("event file: %v %v", info, err)
	}
	// A name is written once: the second write fails and the first is intact.
	if err := w.WriteEvent("000001-session_start.json", []byte("second\n")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second write = %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "000001-session_start.json")); string(got) != "first\n" {
		t.Fatalf("an event was replaced: %q", got)
	}
	// Names are the fixed shape only.
	for _, name := range []string{"../escape.json", "000001-Evil.json", "1-x.json", "000001-session_start.json.bak", "", "000002-a/b.json", "/abs/000002-x.json"} {
		if err := w.WriteEvent(name, []byte("x")); err == nil {
			t.Errorf("WriteEvent(%q) was accepted", name)
		}
	}
	if names := auditNames(t, dir); len(names) != 1 {
		t.Fatalf("directory holds %v", names)
	}
}

func TestDirAuditWriterRefusesADirectoryThatIsNotItsOwn(t *testing.T) {
	t.Run("the session directory is a symlink", func(t *testing.T) {
		l := newLayoutT(t, t.TempDir(), t.TempDir())
		outside := t.TempDir()
		if err := os.MkdirAll(l.AuditRoot(), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, l.AuditDir(sessionA)); err != nil {
			t.Fatal(err)
		}
		if w, err := NewDirAuditWriter(l, sessionA); err == nil {
			closeOrFail(t, w)
			t.Fatal("opened an audit directory that is a symlink")
		}
	})
	t.Run("a parent leaves the data dir", func(t *testing.T) {
		data, outside := t.TempDir(), t.TempDir()
		if err := os.Symlink(outside, filepath.Join(data, "mcp")); err != nil {
			t.Fatal(err)
		}
		l := newLayoutT(t, t.TempDir(), data)
		if w, err := NewDirAuditWriter(l, sessionA); err == nil {
			closeOrFail(t, w)
			t.Fatal("followed a symlink out of the data dir")
		}
		if entries, _ := os.ReadDir(outside); len(entries) != 0 {
			t.Fatalf("wrote outside the data dir: %v", entries)
		}
	})
	t.Run("a session id that is not one", func(t *testing.T) {
		l := newLayoutT(t, t.TempDir(), t.TempDir())
		for _, id := range []string{"", "../x", "short", sessionA + "0"} {
			if w, err := NewDirAuditWriter(l, id); err == nil {
				closeOrFail(t, w)
				t.Errorf("accepted session id %q", id)
			}
		}
	})
}

func TestDirAuditWriterDiscardsAHalfWrittenEvent(t *testing.T) {
	l := newLayoutT(t, t.TempDir(), t.TempDir())
	w, err := NewDirAuditWriter(l, sessionA)
	if err != nil {
		t.Fatal(err)
	}
	defer closeOrFail(t, w)
	name := "000001-call_start.json"
	if err := os.WriteFile(filepath.Join(l.AuditDir(sessionA), name), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.discard(name)
	if names := auditNames(t, l.AuditDir(sessionA)); len(names) != 0 {
		t.Fatalf("a partial event is left: %v", names)
	}
	// Nothing to discard is not an error.
	w.discard(name)
}
