package spec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Prometheus spec row C25 asks whether Alertmanager holds THIS site's Watchdog.
// On a freshly applied (or recreated) pilot-prometheus the answer is "not yet"
// for a minute or two: Prometheus's first send often happens before
// Alertmanager's discovery finishes and is dropped, and the next send is a
// minute later (docs/verification/prometheus.md section 5). A row that asked
// once reported FAIL on every healthy fresh apply (review finding F3 of #506).
//
// The row therefore polls with a bound. These tests lock the three parts of
// that: the bound is long enough for the documented delay, the spec's row
// timeout covers the bound plus the last attempt (otherwise pilot verify kills
// the row at its default 15 seconds and reports a timeout, not a verdict), and
// the row really does wait for a late Watchdog, still refuses another site's
// Watchdog, and does not wait when no Alertmanager is configured. The Expected
// value stays "0": polling must not loosen what counts as delivered.

const prometheusSpecPath = "../../docs/verification/prometheus.md"

var c25DeadlineRe = regexp.MustCompile(`\$\(\( \$\(date \+%s\) \+ (\d+) \)\)`)

func prometheusC25(t *testing.T) (command string, deadline int, rowTimeout time.Duration) {
	t.Helper()
	s, err := Parse(prometheusSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Rows {
		if r.ID != "C25" {
			continue
		}
		if r.Expected != "0" {
			t.Fatalf("C25 expected must stay \"0\"; got %q", r.Expected)
		}
		m := c25DeadlineRe.FindStringSubmatch(r.Command)
		if m == nil {
			t.Fatalf("C25 has no bounded wait (`end=$(( $(date +%%s) + N ))`); got %q", r.Command)
		}
		n, _ := strconv.Atoi(m[1])
		return r.Command, n, r.Timeout
	}
	t.Fatal("prometheus.md has no row C25")
	return "", 0, 0
}

func TestRegression_PrometheusC25WaitsForTheWatchdogWithABound(t *testing.T) {
	command, deadline, timeout := prometheusC25(t)

	// The documented delay is "one to two minutes" after a fresh apply.
	if deadline < 120 {
		t.Errorf("C25 waits at most %d seconds; a fresh apply needs up to two minutes for the Watchdog to arrive", deadline)
	}
	// One more poll can start just before the deadline: Prometheus lookup (5s)
	// + Alertmanager query (8s) + the sleep (5s).
	const lastAttempt = 5 + 8 + 5
	if want := time.Duration(deadline+lastAttempt) * time.Second; timeout < want {
		t.Errorf("the row timeout is %v (`> 驗證逾時：`), shorter than the wait %ds + the last attempt %ds: pilot verify would kill the row before it can answer",
			timeout, deadline, lastAttempt)
	}
	for _, want := range []string{
		"while :",      // a loop,
		"sleep 5",      // that pauses between polls,
		"break",        // and ends at the deadline,
		"echo 0; exit", // as soon as the Watchdog shows up
	} {
		if !strings.Contains(command, want) {
			t.Errorf("C25 must contain %q; got %q", want, command)
		}
	}
	// Every poll re-reads the Alertmanager Prometheus reports: the lookup is in
	// the loop, not before it.
	loop := command[strings.Index(command, "while :"):]
	if !strings.Contains(loop, "/api/v1/alertmanagers") {
		t.Errorf("C25 must look up the Alertmanager inside the loop; got %q", command)
	}
}

// c25Shim writes a curl that plays Prometheus (the Alertmanager list) and
// Alertmanager (the alerts), where the Watchdog carrying `sentSite` appears
// readyAfter seconds after the call.
func c25Shim(t *testing.T, readyAfter int, sentSite string) []string {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/bash
url=""
for a in "$@"; do case "$a" in http://*) url=$a;; esac; done
case "$url" in
  http://127.0.0.1:9090/api/v1/alertmanagers)
    printf '{"status":"success","data":{"activeAlertmanagers":[{"url":"http://am.test:9093/api/v2/alerts"}],"droppedAlertmanagers":[]}}' ;;
  http://am.test:9093/api/v2/alerts)
    if [ "$(date +%s)" -ge "$C25_READY_AT" ]; then
      printf '[{"labels":{"alertname":"Watchdog","severity":"none","site":"%s"},"status":{"state":"active"}}]' "$C25_SENT_SITE"
    else printf '[]'; fi ;;
  *) echo "unexpected url $url" >&2; exit 22 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{
		"PATH=" + dir + ":" + os.Getenv("PATH"),
		fmt.Sprintf("C25_READY_AT=%d", time.Now().Unix()+int64(readyAfter)),
		"C25_SENT_SITE=" + sentSite,
	}
}

func c25Config(t *testing.T, withAlerting bool) string {
	t.Helper()
	cfg := "global:\n  scrape_interval: 15s\n  external_labels:\n    site: \"lab\"\n"
	if withAlerting {
		cfg += "alerting:\n  alertmanagers:\n    - static_configs:\n        - targets: [\"alertmanager:9093\"]\n"
	}
	path := filepath.Join(t.TempDir(), "prometheus.yml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRegression_PrometheusC25RowAnswersOnTheRealOutcome(t *testing.T) {
	if testing.Short() {
		t.Skip("waits a few seconds for the simulated Watchdog")
	}
	_, deadline, _ := prometheusC25(t)
	const cfgPath = "/etc/pilot/prometheus/prometheus.yml"
	short := fmt.Sprintf("+ %d )", deadline)
	run := func(cfg string, readyAfter int, sentSite string, shortenTo int) (string, time.Duration) {
		rewrite := map[string]string{cfgPath: cfg}
		if shortenTo > 0 {
			rewrite[short] = fmt.Sprintf("+ %d )", shortenTo)
		}
		start := time.Now()
		out := runSpecRow(t, prometheusSpecPath, "C25", rewrite, c25Shim(t, readyAfter, sentSite))
		return out, time.Since(start)
	}

	t.Run("a Watchdog that is already there passes at once", func(t *testing.T) {
		if out, took := run(c25Config(t, true), -1, "lab", 0); out != "0" || took > 4*time.Second {
			t.Fatalf("C25 = %q after %v, want \"0\" without waiting", out, took)
		}
	})
	t.Run("a Watchdog that arrives late passes, after waiting for it", func(t *testing.T) {
		out, took := run(c25Config(t, true), 3, "lab", 0)
		if out != "0" {
			t.Fatalf("C25 = %q, want \"0\": the Watchdog arrived within the wait", out)
		}
		if took < 4*time.Second {
			t.Fatalf("C25 answered after %v, before the Watchdog existed: it did not poll", took)
		}
	})
	t.Run("another site's Watchdog does not count", func(t *testing.T) {
		if out, _ := run(c25Config(t, true), -1, "other-site", 3); out != "1" {
			t.Fatalf("C25 = %q, want \"1\": only this site's Watchdog proves delivery", out)
		}
	})
	t.Run("a Watchdog that never arrives fails when the wait is over", func(t *testing.T) {
		out, took := run(c25Config(t, true), 3600, "lab", 3)
		if out != "1" {
			t.Fatalf("C25 = %q, want \"1\"", out)
		}
		if took < 3*time.Second {
			t.Fatalf("C25 gave up after %v, before its (shortened) wait of 3s", took)
		}
	})
	t.Run("no alerting block fails without waiting", func(t *testing.T) {
		if out, took := run(c25Config(t, false), -1, "lab", 0); out != "1" || took > 4*time.Second {
			t.Fatalf("C25 = %q after %v, want \"1\" at once: nothing is configured that could deliver", out, took)
		}
	})
}
