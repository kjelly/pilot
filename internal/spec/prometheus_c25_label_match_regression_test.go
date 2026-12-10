package spec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/execfile"
)

// Prometheus spec row C25 compares the site Prometheus was configured with
// against the labels of the Watchdog alert Alertmanager holds. The two sides
// spell the same label differently:
//
//   - prometheus.yml carries `prometheus_site_label | to_json`: ansible-core
//     2.19 escapes non-ASCII as \uXXXX (captured: the label `a "b" \ c é` is
//     rendered `"a \"b\" \\ c \u00e9"`, the same capture trickySiteLine holds),
//     and leaves `}` alone;
//   - Alertmanager's /api/v2/alerts is encoded by Go's encoding/json, which
//     writes UTF-8 as is, and escapes & < > as \u0026 \u003c \u003e.
//
// The first version of the row grepped the serialized text
// (`"labels":\{[^}]*\}` and `"site":<the yml spelling>`). It reported a healthy
// site as FAIL for `é` (the spellings differ) and for `region}east` (the `}`
// inside a label value ends the labels object early), review finding P2 of
// #506. The row must decode both sides as JSON and compare the decoded values
// on one and the same Watchdog alert.

type c25SiteCase struct {
	name    string
	site    string // the decoded label value
	ymlLine string // the line prometheus-apply.yml renders into prometheus.yml
}

var c25SiteCases = []c25SiteCase{
	{"ascii", "lab", `    site: "lab"`},
	{"non-ascii", "é", "    site: \"\\u00e9\""},
	{"brace in value", "region}east", `    site: "region}east"`},
	{"quotes backslash and non-ascii", "a \"b\" \\ c é", trickySiteLine},
	{"characters Alertmanager escapes", "a&b<c>", `    site: "a&b<c>"`},
	{"brace and non-ascii", "r}é{", "    site: \"r}\\u00e9{\""},
}

// c25Alert is one alert in the shape of a real /api/v2/alerts element (a
// gettable alert: annotations, timestamps, receivers and status around the
// labels). The annotations hold `}` characters on purpose.
func c25Alert(labels map[string]string, annotations map[string]string) map[string]any {
	if annotations == nil {
		annotations = map[string]string{
			"description": "This is an alert meant to ensure that the entire alerting pipeline is functional. {not a label}",
			"summary":     "closing } brace and {\"json\":\"inside\"}",
		}
	}
	return map[string]any{
		"annotations":  annotations,
		"endsAt":       "2026-12-04T10:05:00.000Z",
		"fingerprint":  "0123456789abcdef",
		"receivers":    []map[string]string{{"name": "default"}},
		"startsAt":     "2026-12-04T09:00:00.000Z",
		"status":       map[string]any{"inhibitedBy": []string{}, "silencedBy": []string{}, "state": "active"},
		"updatedAt":    "2026-12-04T10:00:00.000Z",
		"generatorURL": "http://prometheus:9090/graph?g0.expr=vector%281%29&g0.tab=1",
		"labels":       labels,
	}
}

// c25Body encodes alerts the way Alertmanager does (Go encoding/json with its
// default HTML escaping, the encoder behind go-openapi's JSON producer).
func c25Body(t *testing.T, alerts ...map[string]any) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.NewEncoder(&b).Encode(alerts); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(b.String())
}

func watchdog(site string) map[string]any {
	return c25Alert(map[string]string{"alertname": "Watchdog", "severity": "none", "site": site}, nil)
}

// c25BodyShim writes a curl that plays Prometheus (the Alertmanager list) and
// Alertmanager, which answers with the contents of the file named by
// C25_ALERTS_FILE.
func c25BodyShim(t *testing.T, body string) []string {
	t.Helper()
	dir := t.TempDir()
	alerts := filepath.Join(dir, "alerts.json")
	if err := os.WriteFile(alerts, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/bash
url=""
for a in "$@"; do case "$a" in http://*) url=$a;; esac; done
case "$url" in
  http://127.0.0.1:9090/api/v1/alertmanagers)
    printf '{"status":"success","data":{"activeAlertmanagers":[{"url":"http://am.test:9093/api/v2/alerts"}],"droppedAlertmanagers":[]}}' ;;
  http://am.test:9093/api/v2/alerts)
    cat "$C25_ALERTS_FILE" ;;
  *) echo "unexpected url $url" >&2; exit 22 ;;
esac
`
	if err := execfile.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "C25_ALERTS_FILE=" + alerts}
}

func c25ConfigWithSite(t *testing.T, siteLine string) string {
	t.Helper()
	cfg := "global:\n  scrape_interval: 15s\n  external_labels:\n" + siteLine + "\n" +
		"alerting:\n  alertmanagers:\n    - static_configs:\n        - targets: [\"alertmanager:9093\"]\n"
	path := filepath.Join(t.TempDir(), "prometheus.yml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runC25 runs the real C25 command with its configuration path and its wait
// bound rewritten (wait 0: the loop polls once and gives up), and returns
// stdout and stderr separately plus how long it took. The wait is the
// deadline constant the row already holds.
func runC25(t *testing.T, cfg, body string, wait int) (stdout, stderr string, took time.Duration) {
	t.Helper()
	command, deadline, _ := prometheusC25(t)
	command = strings.ReplaceAll(command, "/etc/pilot/prometheus/prometheus.yml", cfg)
	from := fmt.Sprintf("+ %d )", deadline)
	if !strings.Contains(command, from) {
		t.Fatalf("C25 no longer holds %q; update the harness", from)
	}
	command = strings.ReplaceAll(command, from, fmt.Sprintf("+ %d )", wait))
	c := exec.Command("sh", "-c", command)
	c.Env = append(os.Environ(), c25BodyShim(t, body)...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	start := time.Now()
	_ = c.Run()
	return out.String(), errb.String(), time.Since(start)
}

// requireVerdict checks the output contract (AGENTS.md section 5.12 item 4,
// #385): stdout is exactly one integer, nothing before it.
func requireVerdict(t *testing.T, stdout, stderr, want string) {
	t.Helper()
	if stdout != want+"\n" {
		t.Fatalf("C25 stdout = %q (stderr %q), want exactly %q", stdout, stderr, want+"\n")
	}
}

func TestRegression_PrometheusC25MatchesTheDecodedSiteOnTheWatchdogAlert(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the row through sh and python3 once per case")
	}
	for _, sc := range c25SiteCases {
		sc := sc
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()
			cfg := c25ConfigWithSite(t, sc.ymlLine)
			other := "other-" + sc.site

			// Should pass: this site's Watchdog is there, alone or between other alerts.
			for name, body := range map[string]string{
				"only this site's Watchdog": c25Body(t, watchdog(sc.site)),
				"between other alerts": c25Body(t,
					c25Alert(map[string]string{"alertname": "HostDown", "site": sc.site}, nil),
					watchdog(other),
					watchdog(sc.site),
					c25Alert(map[string]string{"alertname": "HostDown", "site": other}, nil)),
			} {
				out, errOut, _ := runC25(t, cfg, body, 0)
				if out != "0\n" {
					t.Errorf("%s: C25 stdout = %q (stderr %q), want \"0\\n\": a healthy site must not FAIL; Alertmanager body %s", name, out, errOut, body)
				}
			}

			// Should trigger: the same site is not on a Watchdog alert.
			for name, body := range map[string]string{
				"another site's Watchdog":     c25Body(t, watchdog(other)),
				"a longer site name":          c25Body(t, watchdog(sc.site+"-2")),
				"right site, other alertname": c25Body(t, c25Alert(map[string]string{"alertname": "HostDown", "site": sc.site}, nil)),
				"site and Watchdog on two different alerts": c25Body(t,
					c25Alert(map[string]string{"alertname": "HostDown", "site": sc.site}, nil),
					watchdog(other)),
				"Watchdog without a site label, site only in annotations": c25Body(t,
					c25Alert(map[string]string{"alertname": "Watchdog"}, map[string]string{"site": sc.site})),
				"no alerts":     "[]",
				"not JSON":      "<html>502</html>",
				"an error body": `{"code":500,"message":"{\"site\":\"` + sc.site + `\"}"}`,
			} {
				out, errOut, _ := runC25(t, cfg, body, 0)
				if out != "1\n" {
					t.Errorf("%s: C25 stdout = %q (stderr %q), want \"1\\n\"; Alertmanager body %s", name, out, errOut, body)
				}
			}
		})
	}
}

// A site that cannot be decoded, or decodes to nothing, fails at once: there
// is nothing a Watchdog could match, so the row must not wait for one.
func TestRegression_PrometheusC25FailsAtOnceOnASiteItCannotUse(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the row through sh and python3 once per case")
	}
	for name, line := range map[string]string{
		"empty site":          `    site: ""`,
		"unquoted site":       `    site: lab`,
		"invalid escape":      `    site: "a\uZZZZb"`,
		"unterminated string": `    site: "lab`,
		"unquoted number":     `    site: 5`,
	} {
		cfg := c25ConfigWithSite(t, line)
		// A Watchdog whose site is "" or "lab" is there; it must not rescue a site
		// the row cannot read.
		body := c25Body(t, watchdog(""), watchdog("lab"), watchdog("5"))
		out, errOut, took := runC25(t, cfg, body, 150)
		requireVerdict(t, out, errOut, "1")
		if took > 4*time.Second {
			t.Errorf("%s: C25 took %v, want an immediate fail (no wait for a Watchdog that cannot match)", name, took)
		}
	}
}

// The site reaches python3 as data. A site that spells shell syntax must be
// compared, not executed.
func TestRegression_PrometheusC25NeverExecutesTheSite(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the row through sh and python3 once per case")
	}
	marker := filepath.Join(t.TempDir(), "executed")
	for name, site := range map[string]string{
		"command substitution": "x$(touch " + marker + ")",
		"backticks":            "x`touch " + marker + "`",
		"quote and semicolon":  "x\"; touch " + marker + "; \"",
	} {
		enc, err := json.Marshal(site)
		if err != nil {
			t.Fatal(err)
		}
		cfg := c25ConfigWithSite(t, "    site: "+string(enc))
		out, errOut, _ := runC25(t, cfg, c25Body(t, watchdog(site)), 0)
		if out != "0\n" {
			t.Errorf("%s: C25 stdout = %q (stderr %q), want \"0\\n\" for the matching Watchdog", name, out, errOut)
		}
		out, errOut, _ = runC25(t, cfg, c25Body(t, watchdog("other")), 0)
		if out != "1\n" {
			t.Errorf("%s: C25 stdout = %q (stderr %q), want \"1\\n\" for another site's Watchdog", name, out, errOut)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%s: the site value was executed by the row", name)
		}
	}
}

// The row must say what it compares: decoded JSON on one alert, no pattern
// match over the serialized text (the `[^}]*` object cut and the literal
// `"site":<yml spelling>` grep are the two spellings that failed).
func TestRegression_PrometheusC25DoesNotGrepSerializedLabels(t *testing.T) {
	command, _, _ := prometheusC25(t)
	for _, bad := range []string{`[^}]*`, `\"site\":$site`, `grep -F`, `grep -oE "\"labels\"`} {
		if strings.Contains(command, bad) {
			t.Errorf("C25 must compare decoded JSON, not the serialized text; it still contains %q", bad)
		}
	}
	for _, want := range []string{"json.load", "json.loads", "Watchdog", "labels", "SITE="} {
		if !strings.Contains(command, want) {
			t.Errorf("C25 must contain %q; got %q", want, command)
		}
	}
}
