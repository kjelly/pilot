package rawgrant

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func testClaim(session string) Claim {
	return Claim{SessionID: session, GrantSHA256: sha256Hex([]byte("grant")), SigSHA256: sha256Hex([]byte("sig")), ClaimedAt: "2026-12-19T00:10:00Z"}
}

func TestClaimGrantCreatesAPrivateFileOnce(t *testing.T) {
	l := newLayoutT(t, t.TempDir(), t.TempDir())
	if err := l.claimGrant(testGrantID, testClaim(sessionA)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(l.ClaimPath(testGrantID))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("claim file: %v %v", info, err)
	}
	if dir, err := os.Stat(l.ClaimsDir()); err != nil || dir.Mode().Perm() != 0o700 {
		t.Fatalf("claims dir: %v %v", dir, err)
	}
	got, err := l.readClaim(testGrantID)
	if err != nil || got != testClaim(sessionA) {
		t.Fatalf("readClaim = %+v, %v", got, err)
	}
	before, _ := os.ReadFile(l.ClaimPath(testGrantID))

	err = l.claimGrant(testGrantID, testClaim(sessionB))
	if !errors.Is(err, ErrAlreadyClaimed) || !strings.Contains(err.Error(), sessionA) {
		t.Fatalf("second claim = %v", err)
	}
	// The first claim is not touched by the attempt that lost.
	if after, _ := os.ReadFile(l.ClaimPath(testGrantID)); string(after) != string(before) {
		t.Fatalf("the claim was rewritten: %q -> %q", before, after)
	}
	// Even the same session cannot claim twice.
	if err := l.claimGrant(testGrantID, testClaim(sessionA)); !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("same session claim = %v", err)
	}
	// Another grant is another claim.
	if err := l.claimGrant(strings.Repeat("a", 32), testClaim(sessionB)); err != nil {
		t.Fatal(err)
	}
}

func TestClaimGrantOfManyRacersHasOneWinner(t *testing.T) {
	l := newLayoutT(t, t.TempDir(), t.TempDir())
	const racers = 32
	var wins, losses atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		session := fmt.Sprintf("%032x", i+1)
		go func() {
			defer wg.Done()
			<-start
			switch err := l.claimGrant(testGrantID, testClaim(session)); {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrAlreadyClaimed):
				losses.Add(1)
			default:
				t.Errorf("claim: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || losses.Load() != racers-1 {
		t.Fatalf("wins %d losses %d", wins.Load(), losses.Load())
	}
}

func TestAClaimThatCannotBeReadStillCountsAsUsed(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "not json": "x", "truncated": `{"session_id":"` + sessionA, "unknown field": `{"session_id":"` + sessionA + `","grant_sha256":"x","extra":1}`, "no session": `{"grant_sha256":"x"}`} {
		t.Run(name, func(t *testing.T) {
			l := newLayoutT(t, t.TempDir(), t.TempDir())
			if err := os.MkdirAll(l.ClaimsDir(), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(l.ClaimPath(testGrantID), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := l.claimGrant(testGrantID, testClaim(sessionB)); !errors.Is(err, ErrAlreadyClaimed) {
				t.Fatalf("claim = %v", err)
			}
			if _, err := l.readClaim(testGrantID); err == nil {
				t.Fatal("readClaim accepted a bad claim")
			}
			if got, _ := os.ReadFile(l.ClaimPath(testGrantID)); string(got) != content {
				t.Fatal("the unreadable claim was replaced")
			}
		})
	}
}

func TestAClaimPathThatIsASymlinkIsNeverFollowed(t *testing.T) {
	l := newLayoutT(t, t.TempDir(), t.TempDir())
	if err := os.MkdirAll(l.ClaimsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "victim")
	if err := os.Symlink(target, l.ClaimPath(testGrantID)); err != nil {
		t.Fatal(err)
	}
	err := l.claimGrant(testGrantID, testClaim(sessionA))
	if !errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("claim = %v", err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the claim was written through a symlink")
	}
	if _, err := l.readClaim(testGrantID); err == nil {
		t.Fatal("readClaim followed a symlink")
	}
}

func TestClaimsDirectoryThatEscapesTheDataDirIsRefused(t *testing.T) {
	data := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(data, "mcp")); err != nil {
		t.Fatal(err)
	}
	l := newLayoutT(t, t.TempDir(), data)
	if err := l.claimGrant(testGrantID, testClaim(sessionA)); err == nil || errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("claim = %v", err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("the claims directory was made outside the data dir: %v", entries)
	}
}

func TestClaimGrantRefusesAnIDThatIsNotAGrantID(t *testing.T) {
	l := newLayoutT(t, t.TempDir(), t.TempDir())
	for _, id := range []string{"", "../x", strings.ToUpper(testGrantID), "x"} {
		if err := l.claimGrant(id, testClaim(sessionA)); err == nil {
			t.Errorf("claimed %q", id)
		}
	}
}
