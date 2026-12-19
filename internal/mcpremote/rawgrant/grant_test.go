package rawgrant

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testGrantID = "00112233445566778899aabbccddeeff"
	testDigest  = "0000000000000000000000000000000000000000000000000000000000000000"
)

// validGrantMap is a grant that ParseGrant accepts; the table below changes
// one thing at a time.
func validGrantMap() map[string]any {
	return map[string]any{
		"schema":         Schema,
		"id":             testGrantID,
		"env":            "prod",
		"principal":      "alice@example.invalid",
		"hosts":          []string{"web-1", "web-2"},
		"content_digest": testDigest,
		"not_before":     "2026-12-19T00:00:00Z",
		"not_after":      "2026-12-19T01:00:00Z",
		"reason":         "investigate the disk alert on web-1",
	}
}

func grantJSON(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	m := validGrantMap()
	if mutate != nil {
		mutate(m)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseGrantAcceptsAValidGrant(t *testing.T) {
	g, err := ParseGrant(grantJSON(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if g.ID != testGrantID || g.Env != "prod" || g.Principal != "alice@example.invalid" || len(g.Hosts) != 2 ||
		g.NotAfter.Sub(g.NotBefore) != time.Hour {
		t.Fatalf("parsed %+v", g)
	}
	// The longest window and the largest host list are inside the limits.
	g, err = ParseGrant(grantJSON(t, func(m map[string]any) {
		m["not_after"] = "2026-12-19T12:00:00Z"
		hosts := make([]string, MaxHosts)
		for i := range hosts {
			hosts[i] = "host-" + strings.Repeat("x", i)
		}
		m["hosts"] = hosts
	}))
	if err != nil || len(g.Hosts) != MaxHosts {
		t.Fatalf("limits: %v", err)
	}
}

func TestParseGrantRefusesWhatTheSchemaDoesNotAllow(t *testing.T) {
	cases := []struct {
		name   string
		data   []byte
		reason string
	}{
		{"empty file", []byte{}, ReasonGrantInvalid},
		{"not JSON", []byte("grant"), ReasonGrantInvalid},
		{"array", []byte("[]"), ReasonGrantInvalid},
		{"two documents", append(grantJSON(t, nil), []byte(` {}`)...), ReasonGrantInvalid},
		{"trailing garbage", append(grantJSON(t, nil), []byte(` x`)...), ReasonGrantInvalid},
		{"truncated", grantJSON(t, nil)[:40], ReasonGrantInvalid},
		{"invalid UTF-8", []byte(strings.Replace(string(grantJSON(t, nil)), "investigate", "inv\xffstigate", 1)), ReasonGrantInvalid},
		{"duplicate key", []byte(strings.Replace(string(grantJSON(t, nil)), `"env":"prod"`, `"env":"prod","env":"dev"`, 1)), ReasonGrantInvalid},
		{"duplicate hosts key", []byte(strings.Replace(string(grantJSON(t, nil)), `"hosts":["web-1","web-2"]`, `"hosts":["web-1"],"hosts":["web-2"]`, 1)), ReasonGrantInvalid},
		{"key in another case", []byte(strings.Replace(string(grantJSON(t, nil)), `"id":`, `"ID":`, 1)), ReasonGrantInvalid},
		{"unknown key", grantJSON(t, func(m map[string]any) { m["admin"] = "yes" }), ReasonGrantInvalid},
		{"env is a number", grantJSON(t, func(m map[string]any) { m["env"] = 1 }), ReasonGrantInvalid},
		{"env is null", grantJSON(t, func(m map[string]any) { m["env"] = nil }), ReasonGrantInvalid},
		{"hosts is a string", grantJSON(t, func(m map[string]any) { m["hosts"] = "web-1" }), ReasonGrantInvalid},
		{"hosts holds a number", grantJSON(t, func(m map[string]any) { m["hosts"] = []any{"web-1", 2} }), ReasonGrantInvalid},
		{"hosts holds an object", grantJSON(t, func(m map[string]any) { m["hosts"] = []any{map[string]any{"a": 1}} }), ReasonGrantInvalid},
		{"wrong schema", grantJSON(t, func(m map[string]any) { m["schema"] = "pilot-mcp-raw-grant/v2" }), ReasonGrantInvalid},
		{"id upper case", grantJSON(t, func(m map[string]any) { m["id"] = strings.ToUpper(testGrantID) }), ReasonGrantInvalid},
		{"id short", grantJSON(t, func(m map[string]any) { m["id"] = testGrantID[:31] }), ReasonGrantInvalid},
		{"id with a path", grantJSON(t, func(m map[string]any) { m["id"] = "../../../../etc/passwd" }), ReasonGrantInvalid},
		{"env unknown", grantJSON(t, func(m map[string]any) { m["env"] = "qa" }), ReasonGrantInvalid},
		{"env wildcard", grantJSON(t, func(m map[string]any) { m["env"] = "*" }), ReasonGrantInvalid},
		{"principal empty", grantJSON(t, func(m map[string]any) { m["principal"] = "" }), ReasonGrantInvalid},
		{"principal wildcard", grantJSON(t, func(m map[string]any) { m["principal"] = "*" }), ReasonGrantInvalid},
		{"principal starts with a dash", grantJSON(t, func(m map[string]any) { m["principal"] = "-Ofoo" }), ReasonGrantInvalid},
		{"principal has a space", grantJSON(t, func(m map[string]any) { m["principal"] = "alice bob" }), ReasonGrantInvalid},
		{"principal has a comma", grantJSON(t, func(m map[string]any) { m["principal"] = "alice,bob" }), ReasonGrantInvalid},
		{"principal too long", grantJSON(t, func(m map[string]any) { m["principal"] = strings.Repeat("a", 129) }), ReasonGrantInvalid},
		{"digest short", grantJSON(t, func(m map[string]any) { m["content_digest"] = testDigest[:63] }), ReasonGrantInvalid},
		{"digest upper case", grantJSON(t, func(m map[string]any) { m["content_digest"] = strings.Repeat("A", 64) }), ReasonGrantInvalid},
		{"hosts empty", grantJSON(t, func(m map[string]any) { m["hosts"] = []string{} }), ReasonGrantInvalid},
		{"hosts 33", grantJSON(t, func(m map[string]any) {
			hosts := make([]string, MaxHosts+1)
			for i := range hosts {
				hosts[i] = "host-" + strings.Repeat("x", i)
			}
			m["hosts"] = hosts
		}), ReasonGrantInvalid},
		{"host listed twice", grantJSON(t, func(m map[string]any) { m["hosts"] = []string{"web-1", "web-1"} }), ReasonGrantInvalid},
		{"host all", grantJSON(t, func(m map[string]any) { m["hosts"] = []string{"all"} }), ReasonGrantInvalid},
		{"host pattern", grantJSON(t, func(m map[string]any) { m["hosts"] = []string{"web*"} }), ReasonGrantInvalid},
		{"host list", grantJSON(t, func(m map[string]any) { m["hosts"] = []string{"web-1,web-2"} }), ReasonGrantInvalid},
		{"host with a space", grantJSON(t, func(m map[string]any) { m["hosts"] = []string{"web 1"} }), ReasonGrantInvalid},
		{"host empty", grantJSON(t, func(m map[string]any) { m["hosts"] = []string{""} }), ReasonGrantInvalid},
		{"host too long", grantJSON(t, func(m map[string]any) { m["hosts"] = []string{strings.Repeat("h", 256)} }), ReasonGrantInvalid},
		{"reason empty", grantJSON(t, func(m map[string]any) { m["reason"] = "" }), ReasonGrantInvalid},
		{"reason blank", grantJSON(t, func(m map[string]any) { m["reason"] = "   " }), ReasonGrantInvalid},
		{"reason too long", grantJSON(t, func(m map[string]any) { m["reason"] = strings.Repeat("r", MaxReasonRunes+1) }), ReasonGrantInvalid},
		{"reason has a newline", grantJSON(t, func(m map[string]any) { m["reason"] = "a\nb" }), ReasonGrantInvalid},
		{"reason has a NUL", grantJSON(t, func(m map[string]any) { m["reason"] = "a\x00b" }), ReasonGrantInvalid},
		{"time with an offset", grantJSON(t, func(m map[string]any) { m["not_before"] = "2026-12-19T08:00:00+08:00" }), ReasonGrantInvalid},
		{"time with fractions", grantJSON(t, func(m map[string]any) { m["not_after"] = "2026-12-19T01:00:00.5Z" }), ReasonGrantInvalid},
		{"time date only", grantJSON(t, func(m map[string]any) { m["not_before"] = "2026-12-19" }), ReasonGrantInvalid},
		{"time lower case", grantJSON(t, func(m map[string]any) { m["not_before"] = "2026-12-19t00:00:00z" }), ReasonGrantInvalid},
		{"window empty", grantJSON(t, func(m map[string]any) { m["not_after"] = m["not_before"] }), ReasonGrantInvalid},
		{"window reversed", grantJSON(t, func(m map[string]any) { m["not_after"], m["not_before"] = m["not_before"], m["not_after"] }), ReasonGrantInvalid},
		{"window one second over 12h", grantJSON(t, func(m map[string]any) { m["not_after"] = "2026-12-19T12:00:01Z" }), ReasonWindowTooLong},
		{"window a year", grantJSON(t, func(m map[string]any) { m["not_after"] = "2027-12-19T00:00:00Z" }), ReasonWindowTooLong},
		{"too large", grantJSON(t, func(m map[string]any) { m["reason"] = strings.Repeat("r", MaxGrantBytes) }), ReasonGrantInvalid},
	}
	for _, key := range grantKeys {
		key := key
		cases = append(cases, struct {
			name   string
			data   []byte
			reason string
		}{"missing " + key, grantJSON(t, func(m map[string]any) { delete(m, key) }), ReasonGrantInvalid})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseGrant(tc.data)
			if got := ReasonOf(err); got != tc.reason {
				t.Fatalf("ParseGrant = %v (reason %q), want %q", err, got, tc.reason)
			}
		})
	}
}

// A grant names its snapshot by content_digest alone. commit_sha was once an
// optional field that was only checked for its shape: nothing compared it with
// the session's commit, so an approver who wrote one believed a binding that
// did not exist. It is not a field of the schema now, and a grant that carries
// one, in any shape, is refused rather than ignored.
func TestParseGrantRefusesACommitSHAItDoesNotEnforce(t *testing.T) {
	if _, err := ParseGrant(grantJSON(t, nil)); err != nil {
		t.Fatalf("the control, a grant without commit_sha, is refused: %v", err)
	}
	for name, value := range map[string]any{
		"a sha1":             strings.Repeat("a", 40),
		"a sha256":           strings.Repeat("b", 64),
		"abbreviated":        "abc1234",
		"a ref name":         "main",
		"empty":              "",
		"a number":           7,
		"null":               nil,
		"an object":          map[string]any{"sha": strings.Repeat("a", 40)},
		"a sentinel":         "SENTINEL-do-not-echo",
		"upper case sha1":    strings.Repeat("A", 40),
		"the content digest": testDigest,
		"41 characters":      strings.Repeat("c", 41),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseGrant(grantJSON(t, func(m map[string]any) { m["commit_sha"] = value }))
			if ReasonOf(err) != ReasonGrantInvalid {
				t.Fatalf("ParseGrant = %v (reason %q), want %q", err, ReasonOf(err), ReasonGrantInvalid)
			}
			// The refusal says which field and why, and never the value.
			if !strings.Contains(err.Error(), `unknown field "commit_sha"`) || strings.Contains(err.Error(), "SENTINEL") {
				t.Fatalf("the refusal does not name the field, or it quotes the value: %v", err)
			}
		})
	}
	if slices.Contains(grantKeys, "commit_sha") {
		t.Error("commit_sha is in the grant schema; Check never compares it with anything")
	}
}

func TestGrantErrorsNeverQuoteTheirInput(t *testing.T) {
	const marker = "SENTINEL-do-not-echo"
	// Only a field name and a host name may be named in an error, clipped;
	// the value of every other field stays out of it.
	for name, tc := range map[string]struct {
		mutate func(map[string]any)
		named  bool
	}{
		"env":       {func(m map[string]any) { m["env"] = marker }, false},
		"principal": {func(m map[string]any) { m["principal"] = marker + " x" }, false},
		"reason":    {func(m map[string]any) { m["reason"] = marker + "\n" }, false},
		"id":        {func(m map[string]any) { m["id"] = marker }, false},
		"digest":    {func(m map[string]any) { m["content_digest"] = marker }, false},
		"schema":    {func(m map[string]any) { m["schema"] = marker }, false},
		"time":      {func(m map[string]any) { m["not_before"] = marker }, false},
		"host":      {func(m map[string]any) { m["hosts"] = []string{marker + "*"} }, true},
		"field":     {func(m map[string]any) { m[marker+"-"+strings.Repeat("y", 30)] = "x" }, true},
	} {
		_, err := ParseGrant(grantJSON(t, tc.mutate))
		if err == nil {
			t.Fatalf("%s: accepted a bad grant", name)
		}
		if n := strings.Count(err.Error(), marker); n > 1 || (n == 1 && !tc.named) || len(err.Error()) > 300 {
			t.Errorf("%s: error repeats its input: %v", name, err)
		}
	}
}

func TestGrantCheckAppliesTheSessionAndTheClock(t *testing.T) {
	g, err := ParseGrant(grantJSON(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		ts, err := time.Parse(timeLayout, s)
		if err != nil {
			t.Fatal(err)
		}
		return ts
	}
	cases := []struct {
		name         string
		id, env, dig string
		now          time.Time
		reason       string
	}{
		{"inside the window", testGrantID, "prod", testDigest, at("2026-12-19T00:30:00Z"), ""},
		{"at not_before", testGrantID, "prod", testDigest, at("2026-12-19T00:00:00Z"), ""},
		{"one second before", testGrantID, "prod", testDigest, at("2026-12-18T23:59:59Z"), ReasonNotYetValid},
		{"one second before not_after", testGrantID, "prod", testDigest, at("2026-12-19T00:59:59Z"), ""},
		{"at not_after", testGrantID, "prod", testDigest, at("2026-12-19T01:00:00Z"), ReasonExpired},
		{"long after", testGrantID, "prod", testDigest, at("2027-01-01T00:00:00Z"), ReasonExpired},
		{"another file name", strings.Repeat("a", 32), "prod", testDigest, at("2026-12-19T00:30:00Z"), ReasonGrantInvalid},
		{"another environment", testGrantID, "staging", testDigest, at("2026-12-19T00:30:00Z"), ReasonEnvMismatch},
		{"another snapshot", testGrantID, "prod", strings.Repeat("1", 64), at("2026-12-19T00:30:00Z"), ReasonDigestMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := g.Check(tc.id, tc.env, tc.dig, tc.now)
			if got := ReasonOf(err); got != tc.reason {
				t.Fatalf("Check = %v, want reason %q", err, tc.reason)
			}
		})
	}
}

func TestGrantHasIsAnExactMatch(t *testing.T) {
	g, err := ParseGrant(grantJSON(t, func(m map[string]any) { m["hosts"] = []string{"Web-1", "10.0.0.5"} }))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"Web-1": true, "10.0.0.5": true,
		"web-1": false, "WEB-1": false, "Web-1 ": false, " Web-1": false, "Web-": false, "Web-1.": false,
		"all": false, "*": false, "Web-*": false, "": false, "10.0.0.": false,
	} {
		if got := g.Has(host); got != want {
			t.Errorf("Has(%q) = %v, want %v", host, got, want)
		}
	}
}
