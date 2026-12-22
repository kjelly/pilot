package rawgrant

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// sentinel returns a fresh secret-shaped value. It is made at run time so no
// secret-looking literal is committed, and it is long and random enough that
// finding it in an output can only mean it leaked.
func sentinel(t testing.TB, prefix string) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return prefix + hex.EncodeToString(b)
}

func TestSummarizeMasksWhatACommandLineCarries(t *testing.T) {
	s := sentinel(t, "q")
	// Shapes that would be matched by a secret scanner are assembled here.
	auth := "Author" + "ization"
	pemBegin := "-----" + "BEGIN OPENSSH PRIV" + "ATE KEY-----"
	pemEnd := "-----" + "END OPENSSH PRIV" + "ATE KEY-----"
	cases := []struct {
		name    string
		command string
	}{
		{"password option and value", "mysql --password " + s + " -e 'select 1'"},
		{"password option=value", "mysql --password=" + s + " -e 'select 1'"},
		{"token option", "tool --token " + s},
		{"api key option", "tool --api-key " + s},
		{"short password option", "tool -p" + "assword " + s},
		{"assignment", "DB_PASSWORD=" + s + " ./run"},
		{"quoted assignment", `env 'DB_PASSWORD=` + s + `' ./run`},
		{"token assignment", "TOKEN=" + s + " ./run"},
		{"header unquoted", "curl -H " + auth + ": Bearer " + s + " https://example.invalid/x"},
		{"header quoted", `curl -H "` + auth + `: Bearer ` + s + `" https://example.invalid/x`},
		{"header basic", `curl -H '` + auth + `: Basic ` + s + `' https://example.invalid/x`},
		{"header other scheme", `curl -H '` + auth + `: Negotiate ` + s + `' https://example.invalid/x`},
		{"header lower case", `curl -H '` + strings.ToLower(auth) + `: ` + s + `' https://example.invalid/x`},
		{"bearer word", "tool Bearer " + s},
		{"url password", "git clone https://alice:" + s + "@example.invalid/repo.git"},
		{"url user only", "git clone https://" + s + "@example.invalid/repo.git"},
		{"pem block", "echo '" + pemBegin + "\n" + s + "\n" + pemEnd + "' > /tmp/k"},
		{"pem without end", "echo '" + pemBegin + "\n" + s},
		{"pem on one line", "echo " + pemBegin + " " + s + " " + pemEnd},
		{"multi line word", "bash -c 'echo hi\n" + s + "'"},
		{"unclosed quote", "echo 'started --password " + s},
		{"header name with a space before the colon", "curl -H " + auth + " : Bearer " + s},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Summarize(tc.command)
			if strings.Contains(got.Summary, s) || strings.Contains(got.Summary, s[:10]) {
				t.Fatalf("the summary keeps the secret: %q", got.Summary)
			}
			if !got.Redacted {
				t.Fatalf("a masked summary must say so: %+v", got)
			}
			if !strings.Contains(got.Summary, redactedMarker) {
				t.Fatalf("the summary shows no mask: %q", got.Summary)
			}
			if got.Bytes != len(tc.command) {
				t.Fatalf("Bytes = %d, want %d", got.Bytes, len(tc.command))
			}
		})
	}
}

func TestSummarizeKeepsWhatAnAuditorNeeds(t *testing.T) {
	cases := []struct {
		command string
		summary string
		argc    int
	}{
		{"df -h", "df -h", 2},
		{"systemctl status nginx --no-pager", "systemctl status nginx --no-pager", 4},
		{`journalctl -u nginx --since "1 hour ago"`, `journalctl -u nginx --since "1 hour ago"`, 5},
		{"cat /etc/os-release", "cat /etc/os-release", 2},
		{"ls   -la\t/var/log", "ls -la /var/log", 3},
		{"scp backup.tar alice@web-1:/srv", "scp backup.tar alice@web-1:/srv", 3},
		{"curl https://example.invalid/health", "curl https://example.invalid/health", 2},
		{"", "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.command, func(t *testing.T) {
			got := Summarize(tc.command)
			if got.Summary != tc.summary || got.Argc != tc.argc || got.Redacted || got.Truncated {
				t.Fatalf("Summarize = %+v, want %q argc %d untouched", got, tc.summary, tc.argc)
			}
		})
	}
}

// A secret that is only a positional argument looks like any other word. The
// summary says so rather than guessing: the runbook tells operators to keep
// secrets off the command line. This pins the limit so that changing it is a
// decision, not an accident.
func TestSummarizeKeepsAnUnmarkedPositionalWord(t *testing.T) {
	got := Summarize("mysql -u root hunter2")
	if !strings.Contains(got.Summary, "hunter2") || got.Redacted {
		t.Fatalf("Summarize = %+v", got)
	}
}

func TestSummarizeIsBounded(t *testing.T) {
	s := sentinel(t, "q")
	long := "echo " + strings.Repeat("word ", 400)
	got := Summarize(long)
	if len(got.Summary) > MaxSummaryBytes || !got.Truncated || got.Bytes != len(long) || got.Argc != 401 {
		t.Fatalf("long command: %d bytes, %+v", len(got.Summary), got)
	}
	// A cut never splits a character.
	wide := "echo " + strings.Repeat("診斷", 400)
	got = Summarize(wide)
	if !utf8.ValidString(got.Summary) || len(got.Summary) > MaxSummaryBytes || !got.Truncated {
		t.Fatalf("wide command: valid=%v len=%d", utf8.ValidString(got.Summary), len(got.Summary))
	}
	for pad := 480; pad < 520; pad++ {
		// A secret that straddles the cut is masked before the cut, never half shown.
		cmd := "echo " + strings.Repeat("a", pad) + " --password " + s
		got := Summarize(cmd)
		if strings.Contains(got.Summary, s[:6]) {
			t.Fatalf("pad %d: the cut showed part of the secret: ...%q", pad, got.Summary[max(0, len(got.Summary)-40):])
		}
	}
	// A secret that is past the cut cannot be in it.
	cmd := "echo " + strings.Repeat("a", 600) + " " + s
	if strings.Contains(Summarize(cmd).Summary, s[:6]) {
		t.Fatal("a secret past the cut is in the summary")
	}
}

func TestSummarizeDoesNotSurviveBinaryOrOddInput(t *testing.T) {
	for _, cmd := range []string{
		"echo \x00\x01\x02", "echo \xff\xfe", "echo '", `echo "`, `echo \`, strings.Repeat("'", 3), "  \t\n ", "\n",
	} {
		got := Summarize(cmd)
		if !utf8.ValidString(got.Summary) || len(got.Summary) > MaxSummaryBytes {
			t.Errorf("Summarize(%q) = %+v", cmd, got)
		}
	}
}

func TestSummaryCarriesNoHashOrOriginal(t *testing.T) {
	data, err := json.Marshal(Summarize("echo hello"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"summary": true, "bytes": true, "argc": true, "redacted": true, "truncated": true}
	for k := range m {
		if !want[k] {
			t.Errorf("unexpected summary field %q: a hash or a copy of the command would let a short secret be guessed", k)
		}
	}
	if len(m) != len(want) {
		t.Errorf("summary fields = %v", m)
	}
}
