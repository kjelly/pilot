package spec

import (
	"os"
	"sort"
	"strings"
	"testing"
)

// A run that selects tags (site.yml imports the play with tags; --tags and --skip-tags narrow it
// further) must not read state its selection did not establish. These tests run the production
// play, with a fake package install that keeps the production tags, over every host state a
// selection can meet.

// The host states of the table.
const (
	ntpClientNoChrony   = 'A' // no package, no configuration
	ntpClientDistroConf = 'B' // package with the distribution's file, chronyd running it
	ntpClientManaged    = 'C' // the managed file, chronyd running it
	ntpClientManagedOff = 'D' // the managed file, chronyd stopped
	ntpClientNoConfFile = 'F' // package, but its configuration file was removed
	ntpClientRunsOlder  = 'H' // the managed file, chronyd still runs an older configuration
	ntpClientEdited     = 'I' // the managed file edited by hand, chronyd running it
)

// ntpClientManagedConf is the file the playbook writes for these servers on Ubuntu.
func ntpClientManagedConf(servers ...string) string {
	var b strings.Builder
	b.WriteString("# Managed by pilot: ntp-client (ntp-client-apply.yml). Local edits are overwritten.\n")
	for _, s := range servers {
		b.WriteString("server " + s + " iburst maxpoll 6\n")
	}
	b.WriteString("driftfile /var/lib/chrony/chrony.drift\nmakestep 1.0 3\nrtcsync\nlogdir /var/log/chrony\n")
	return b.String()
}

// ntpClientSeed turns the harness (state B) into another host state.
func ntpClientSeed(t *testing.T, h *resticHarness, state rune) {
	t.Helper()
	conf := "etc/chrony/chrony.conf"
	managed := ntpClientManagedConf("10.0.0.5", "time-2")
	desired := "10.0.0.5\ntime-2\n"
	managedHost := func(running string) {
		h.write(conf, managed, 0o644)
		h.write(conf+".pre-ntp-client.bak", ntpClientDistro, 0o644)
		h.write("running", running, 0o644)
	}
	switch state {
	case ntpClientNoChrony:
		for _, rel := range []string{conf, "usr/sbin/chronyd", "pkg", "etc/systemd/system/chrony.service"} {
			if err := os.Remove(h.p(rel)); err != nil {
				t.Fatal(err)
			}
		}
		h.seedUnitFlags("chrony.service", false, false)
	case ntpClientDistroConf:
	case ntpClientManaged:
		managedHost(desired)
	case ntpClientManagedOff:
		managedHost(desired)
		h.seedUnitFlags("chrony.service", true, false)
	case ntpClientNoConfFile:
		if err := os.Remove(h.p(conf)); err != nil {
			t.Fatal(err)
		}
		h.seedUnitFlags("chrony.service", true, false)
	case ntpClientRunsOlder:
		managedHost("192.0.2.123\n")
	case ntpClientEdited:
		h.write(conf, strings.Replace(managed, "server 10.0.0.5", "server 198.51.100.7", 1), 0o644)
		h.write(conf+".pre-ntp-client.bak", ntpClientDistro, 0o644)
		h.write("running", desired, 0o644)
	default:
		t.Fatalf("host state %c", state)
	}
}

type ntpClientCell struct {
	name  string
	state rune
	tags  []string
	skip  []string
	check bool
	// imp runs the play through an import_playbook with tags (the site.yml shape); cold gives the
	// play no ansible_os_family, as a host whose fact cache is empty (the real facts are used).
	imp, cold bool
	// A symlinked configuration file.
	symlink bool
	// silent and stale are the servers chronyd never answered and the one it follows but that
	// stopped answering.
	silent, stale string

	// fail is the prefix of the first failed task ("" is a run that passes); text must be in the
	// messages of the run, absent in none of them.
	fail string
	text []string
	not  []string
	// conf is "keep" or "managed"; up is the number of start and restart calls on chronyd.
	conf string
	up   int
	// changed: 0 is not checked, 1 nothing changed, 2 something changed.
	changed int
}

const (
	ntpClientChangedNone = 1
	ntpClientChangedSome = 2
)

func ntpClientCells() []ntpClientCell {
	var cells []ntpClientCell
	add := func(c ntpClientCell) { cells = append(cells, c) }
	unrelated := []string{"freeipa"}
	g4 := "Gate G4"
	g5 := "Gate G5"
	includeC1 := []string{"include C1", "does not install it"}
	repurge := []string{"apt-get purge chrony", "run again without --tags"}

	// A selection with no tag of this play reads nothing and changes nothing.
	add(ntpClientCell{name: "A unrelated tag", state: ntpClientNoChrony, tags: unrelated, conf: "keep", changed: ntpClientChangedNone})
	add(ntpClientCell{name: "A unrelated tag via import", state: ntpClientNoChrony, tags: unrelated, imp: true, conf: "keep", changed: ntpClientChangedNone})
	add(ntpClientCell{name: "A unrelated tag via import, cold facts", state: ntpClientNoChrony, tags: unrelated, imp: true, cold: true, conf: "keep", changed: ntpClientChangedNone})
	add(ntpClientCell{name: "C unrelated tag via import, cold facts", state: ntpClientManaged, tags: unrelated, imp: true, cold: true, conf: "keep", changed: ntpClientChangedNone})
	add(ntpClientCell{name: "C unrelated tag via import", state: ntpClientManaged, tags: unrelated, imp: true, conf: "keep", changed: ntpClientChangedNone})

	// No chrony, and a selection that does not install it: Gate G4 names C1.
	add(ntpClientCell{name: "A C2", state: ntpClientNoChrony, tags: []string{"C2"}, fail: g4, text: includeC1, conf: "keep"})
	add(ntpClientCell{name: "A C3", state: ntpClientNoChrony, tags: []string{"C3"}, fail: g4, text: includeC1, conf: "keep"})
	add(ntpClientCell{name: "A skip C1", state: ntpClientNoChrony, skip: []string{"C1"}, fail: g4, text: includeC1, conf: "keep"})
	add(ntpClientCell{name: "A check C2", state: ntpClientNoChrony, tags: []string{"C2"}, check: true, fail: g4, text: includeC1, conf: "keep"})
	add(ntpClientCell{name: "A all tags", state: ntpClientNoChrony, conf: "managed", up: 2, changed: ntpClientChangedSome})
	add(ntpClientCell{name: "A check, no tags", state: ntpClientNoChrony, check: true, conf: "keep", changed: ntpClientChangedNone})

	// The package without its configuration file: a reinstall does not bring it back on Ubuntu (ucf
	// keeps the deletion), so the gate names the purge, whatever the selection.
	add(ntpClientCell{name: "F all tags", state: ntpClientNoConfFile, fail: g4, text: repurge, not: []string{"include C1"}, conf: "keep"})
	add(ntpClientCell{name: "F check, no tags", state: ntpClientNoConfFile, check: true, fail: g4, text: repurge, conf: "keep"})
	add(ntpClientCell{name: "F C3", state: ntpClientNoConfFile, tags: []string{"C3"}, fail: g4, text: repurge, conf: "keep"})
	add(ntpClientCell{name: "F C1", state: ntpClientNoConfFile, tags: []string{"C1"}, conf: "keep", changed: ntpClientChangedNone})
	add(ntpClientCell{name: "F unrelated tag", state: ntpClientNoConfFile, tags: unrelated, conf: "keep", changed: ntpClientChangedNone})

	// A file C3 does not write, and a selection that does not write it: nothing is restarted
	// for, or waited on, a configuration this run did not put there.
	add(ntpClientCell{name: "B C4", state: ntpClientDistroConf, tags: []string{"C4"}, fail: g5, text: []string{"Include C3"}, conf: "keep"})
	add(ntpClientCell{name: "B C5", state: ntpClientDistroConf, tags: []string{"C5"}, fail: g5, text: []string{"Include C3"}, conf: "keep"})
	add(ntpClientCell{name: "I C4", state: ntpClientEdited, tags: []string{"C4"}, fail: g5, text: []string{"Include C3"}, conf: "keep"})
	add(ntpClientCell{name: "I C5", state: ntpClientEdited, tags: []string{"C5"}, fail: g5, text: []string{"Include C3"}, conf: "keep"})
	add(ntpClientCell{name: "B all tags", state: ntpClientDistroConf, conf: "managed", up: 1, changed: ntpClientChangedSome})
	// A file that is what C3 writes needs no C3 in the run, and a symlink to it is read through.
	add(ntpClientCell{name: "C C4", state: ntpClientManaged, tags: []string{"C4"}, conf: "keep", up: 0, changed: ntpClientChangedNone})
	add(ntpClientCell{name: "C C4, symlinked file", state: ntpClientManaged, tags: []string{"C4"}, symlink: true, conf: "keep", up: 0, changed: ntpClientChangedNone})

	// The wait compares what chronyd follows with the desired servers.
	add(ntpClientCell{name: "H C5", state: ntpClientRunsOlder, tags: []string{"C5"}, fail: "NTP client — wait until",
		text: []string{"chronyd follows 192.0.2.123", "which is not one of", "Include C4"}, not: []string{"UDP 123"}, conf: "keep", up: 0})
	add(ntpClientCell{name: "H C4", state: ntpClientRunsOlder, tags: []string{"C4"}, conf: "keep", up: 1})
	add(ntpClientCell{name: "D C5", state: ntpClientManagedOff, tags: []string{"C5"}, fail: "NTP client — wait until",
		text: []string{"did not answer chronyc"}, not: []string{"chronyd follows", "UDP 123"}, conf: "keep"})
	// A desired server that is still selected but no longer answers is the server's problem.
	add(ntpClientCell{name: "C C5, the followed server stopped answering", state: ntpClientManaged, tags: []string{"C5"}, stale: "10.0.0.5", silent: "time-2",
		fail: "NTP client — wait until", text: []string{"Check that the server is running"}, not: []string{"chronyd follows", "did not answer chronyc"}, conf: "keep"})

	// What --skip-tags C2..C5 does on a host with chrony is what it did before the gates.
	type skipped struct {
		state rune
		conf  [4]string // for C2..C5
		up    [4]int
	}
	for _, s := range []skipped{
		{ntpClientDistroConf, [4]string{"managed", "keep", "managed", "managed"}, [4]int{1, 0, 0, 1}},
		{ntpClientManaged, [4]string{"keep", "keep", "keep", "keep"}, [4]int{0, 0, 0, 0}},
		{ntpClientManagedOff, [4]string{"keep", "keep", "keep", "keep"}, [4]int{1, 1, 1, 1}},
		{ntpClientRunsOlder, [4]string{"keep", "keep", "keep", "keep"}, [4]int{1, 0, 0, 1}},
		{ntpClientEdited, [4]string{"managed", "keep", "managed", "managed"}, [4]int{1, 0, 0, 1}},
	} {
		for i, tag := range []string{"C2", "C3", "C4", "C5"} {
			add(ntpClientCell{name: string(s.state) + " skip " + tag, state: s.state, skip: []string{tag}, conf: s.conf[i], up: s.up[i]})
		}
	}
	return cells
}

func TestRegression_NTPClientSelectionsByHostState(t *testing.T) {
	t.Parallel()
	for _, c := range ntpClientCells() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newNTPClientHarness(t)
			ntpClientSeed(t, h, c.state)
			confPath := h.p("etc/chrony/chrony.conf")
			if c.symlink {
				real := h.p("real-chrony.conf")
				if err := os.Rename(confPath, real); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(real, confPath); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := h.read("etc/chrony/chrony.conf")
			opts := ntpClientOpts(h, c.silent, nil)
			if c.stale != "" {
				opts.Env = append(opts.Env, "NTP_STALE="+c.stale)
			}
			if c.cold {
				delete(opts.Extra, "ansible_os_family")
				opts.Extra["ntp_client_unit"] = "chrony.service"
				opts.Extra["ntp_client_driftfile"] = "/var/lib/chrony/chrony.drift"
			}
			opts.Tags, opts.SkipTags, opts.Check = c.tags, c.skip, c.check
			if c.imp {
				opts.ImportTags = []string{"infra", "ntp-client"}
			}
			run := h.run(opts)

			failed := run.failureMsg()
			if c.fail == "" && run.Failed() {
				t.Fatalf("the run failed: %s\n%s", failed, run.messages())
			}
			if c.fail != "" && (!run.Failed() || !strings.HasPrefix(failed, c.fail)) {
				t.Fatalf("want the run to fail at %q, got failed=%v: %s", c.fail, run.Failed(), failed)
			}
			msgs := run.messages()
			for _, want := range c.text {
				if !strings.Contains(msgs, want) {
					t.Errorf("the run does not say %q:\n%s", want, msgs)
				}
			}
			for _, bad := range c.not {
				if strings.Contains(msgs, bad) {
					t.Errorf("the run says %q:\n%s", bad, msgs)
				}
			}
			after, _ := h.read("etc/chrony/chrony.conf")
			switch c.conf {
			case "keep":
				if after != before {
					t.Errorf("the configuration changed:\n%s", after)
				}
			case "managed":
				if after != ntpClientManagedConf("10.0.0.5", "time-2") {
					t.Errorf("the configuration is not the managed one:\n%s", after)
				}
			}
			if up := ntpClientVerbCalls(h, "start") + ntpClientVerbCalls(h, "restart"); up != c.up {
				t.Errorf("chronyd was started or restarted %d times, want %d: %v", up, c.up, h.calls())
			}
			switch c.changed {
			case ntpClientChangedNone:
				if run.anyChanged() {
					t.Errorf("a task changed something:\n%s", run.Raw)
				}
			case ntpClientChangedSome:
				if !run.anyChanged() {
					t.Error("nothing changed")
				}
			}
		})
	}
}

// ntpClientTasks returns the pre_tasks and the tasks of the first play, with the tasks nested in
// a block (not its rescue) after their block.
func ntpClientTasks(t *testing.T) (pre, tasks []map[string]any) {
	t.Helper()
	play := loadFirstPlay(t, "ntp-client-apply.yml")
	var flat func(list []any) []map[string]any
	flat = func(list []any) []map[string]any {
		var out []map[string]any
		for _, raw := range list {
			m := raw.(map[string]any)
			out = append(out, m)
			if nested, ok := m["block"].([]any); ok {
				out = append(out, flat(nested)...)
			}
		}
		return out
	}
	return flat(play["pre_tasks"].([]any)), flat(play["tasks"].([]any))
}

func ntpClientTagSet(t *testing.T, task map[string]any) []string {
	t.Helper()
	var tags []string
	raw, _ := task["tags"].([]any)
	for _, v := range raw {
		tags = append(tags, v.(string))
	}
	sort.Strings(tags)
	return tags
}

func ntpClientFind(t *testing.T, list []map[string]any, prefix string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, m := range list {
		if name, _ := m["name"].(string); strings.HasPrefix(name, prefix) {
			if found != nil {
				t.Fatalf("two tasks start with %q", prefix)
			}
			found = m
		}
	}
	if found == nil {
		t.Fatalf("no task starts with %q", prefix)
	}
	return found
}

func ntpClientIndex(list []map[string]any, prefix string) int {
	for i, m := range list {
		if name, _ := m["name"].(string); strings.HasPrefix(name, prefix) {
			return i
		}
	}
	return -1
}

func TestRegression_NTPClientGatesCoverTheirTags(t *testing.T) {
	t.Parallel()
	pre, tasks := ntpClientTasks(t)
	same := func(what string, a, b map[string]any) {
		t.Helper()
		if x, y := strings.Join(ntpClientTagSet(t, a), ","), strings.Join(ntpClientTagSet(t, b), ","); x != y {
			t.Errorf("%s: tags %s, want %s", what, x, y)
		}
	}

	// Gate G4 covers every tag of the configuration block, which is every tag of the play but
	// C1 and always.
	covered := map[string]bool{}
	for _, m := range tasks {
		for _, tag := range ntpClientTagSet(t, m) {
			if tag != "always" && tag != "C1" {
				covered[tag] = true
			}
		}
	}
	var want []string
	for tag := range covered {
		want = append(want, tag)
	}
	sort.Strings(want)
	g4 := ntpClientFind(t, tasks, "Gate G4")
	if got := ntpClientTagSet(t, g4); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("Gate G4 tags %v, want every tag of the play but C1: %v", got, want)
	}

	// The restart decision and the wait act on what C3 writes: Gate G5 has the wait's tags, and
	// the marker has the tags of the write.
	same("Gate G5 and the wait", ntpClientFind(t, tasks, "Gate G5"), ntpClientFind(t, tasks, "NTP client — wait until"))
	marker := ntpClientFind(t, tasks, "NTP client — this run writes chrony.conf")
	same("the marker and the write", marker, ntpClientFind(t, tasks, "NTP client — write chrony.conf"))
	if got := ntpClientTagSet(t, marker); len(got) != 1 || got[0] != "C3" {
		t.Errorf("the marker has tags %v, want C3 alone", got)
	}
	g5 := ntpClientFind(t, tasks, "Gate G5")
	if !strings.Contains(strings.Join(ntpClientTagSet(t, g5), ","), "C3") {
		t.Error("Gate G5 is not run by a selection that writes the file")
	}

	// The preview of a host without chrony ends the run only in a run that installs it.
	install := ntpClientFind(t, tasks, "NTP client — install chrony (Ubuntu)")
	same("the install and the preview", install, ntpClientFind(t, tasks, "NTP client — preview on a host without chrony"))
	same("the install and the end of the preview", install, ntpClientFind(t, tasks, "NTP client — end the preview"))
	same("the two installs", install, ntpClientFind(t, tasks, "NTP client — install chrony (EL)"))
	for _, name := range []string{"NTP client — preview on a host without chrony", "NTP client — end the preview"} {
		if when, _ := ntpClientFind(t, tasks, name)["when"].(string); !strings.Contains(when, "ntp_client_chronyd_stat") || strings.Contains(when, "ntp_client_conf_stat") {
			t.Errorf("%q is judged by %q: it must read whether chrony is installed, not the configuration file", name, when)
		}
	}

	// Facts are gathered by an always task before the gate that reads them.
	setup := ntpClientFind(t, pre, "NTP client — gather facts")
	if got := ntpClientTagSet(t, setup); len(got) != 1 || got[0] != "always" {
		t.Errorf("the fact gathering has tags %v, want always", got)
	}
	if ntpClientIndex(pre, "NTP client — gather facts") > ntpClientIndex(pre, "Gate G2") {
		t.Error("facts are gathered after Gate G2, which reads them")
	}

	// What the gates read is read in every run, and the file only when it is there.
	for _, name := range []string{"NTP client — is chrony installed here", "NTP client — is chrony already configured here"} {
		stat := ntpClientFind(t, tasks, name)
		if got := ntpClientTagSet(t, stat); len(got) != 1 || got[0] != "always" {
			t.Errorf("%q has tags %v, want always", name, got)
		}
		if args, _ := stat["ansible.builtin.stat"].(map[string]any); args["follow"] != true {
			t.Errorf("%q does not follow a symlink", name)
		}
	}
	slurp := ntpClientFind(t, tasks, "NTP client — read the configuration in place")
	if got := ntpClientTagSet(t, slurp); len(got) != 1 || got[0] != "always" {
		t.Errorf("the slurp has tags %v, want always", got)
	}
	if when, _ := slurp["when"].(string); !strings.Contains(when, "ntp_client_conf_stat.stat.exists") {
		t.Errorf("the slurp of a file that may not exist has when %q", when)
	}
	if play := loadFirstPlay(t, "ntp-client-apply.yml"); play["gather_facts"] != false {
		t.Error("the play gathers facts itself: a play imported with tags gathers only when one of them is selected")
	}
}
