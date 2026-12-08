package cmd

import (
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455 for `pilot hotfix wazuh-manager-upgrade`: every value the command reads out of what Ansible displays
// (the ad-hoc observation's callback document, the PLAY RECAP, the version-only marker) is masked by
// ansible-core 2.22, and a masked reading is a refusal that says why, never a clean value, a zero or "no result".
// The ansible-2.22-* fixtures of internal/hotfix/testdata are real ansible-core 2.22.1 captures (the README of
// that directory says how each was made); the unmasked ones are the passing controls.

func hotfixMgrUpMaskedRefusal(t *testing.T, err error, out string, mustNot ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("a masked reading was accepted\n%s", out)
	}
	msg := err.Error()
	for _, want := range []string{ansible.MaskPlaceholder, "run where Ansible does not mask"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not say the output is masked and what to do (missing %q): %v", want, err)
		}
	}
	for _, bad := range mustNot {
		if strings.Contains(msg, bad) {
			t.Errorf("the refusal holds %q: %v", bad, err)
		}
	}
}

func TestHotfixMgrUpObservationRefusesMaskedOutput(t *testing.T) {
	for name, tc := range map[string]struct {
		doc     string
		exit    int
		mustNot []string
		// say is what the refusal must say about which reading was masked: the branch that caught it, not only "masked".
		say string
	}{
		// A vault value "4" prints the release as <placeholder>.1<placeholder>.1: valid JSON, not a version.
		"a masked version": {hotfixMgrUpFixture(t, "ansible-2.22-masked-adhoc-version.json"), 0, []string{"正式版本", "沒有對它回報任何結果"}, "含有 " + ansible.MaskPlaceholder},
		// A vault value "0" prints an rc and the stats counts as the placeholder: not valid JSON.
		"a masked rc (invalid JSON)": {hotfixMgrUpFixture(t, "ansible-2.22-masked-adhoc-rc.json"), 0, []string{"沒有對它回報任何結果"}, "不是合法的 JSON"},
		// A vault value "stdout" prints the field's name as the placeholder: the field is missing.
		"a masked field name stdout": {hotfixMgrUpFixture(t, "ansible-2.22-masked-adhoc-key-stdout.json"), 0, []string{"正式版本", "沒有對它回報任何結果"}, "欄位名稱被遮蔽"},
		"a masked field name failed": {hotfixMgrUpFixture(t, "ansible-2.22-masked-adhoc-key-failed.json"), 2, []string{"coordinator（"}, "欄位名稱被遮蔽"},
		// A vault value that is a part of the host name masks the key of the result.
		"a masked host name": {hotfixMgrUpFixture(t, "ansible-2.22-masked-adhoc-host.json"), 0, []string{"沒有對它回報任何結果"}, "沒有 manager 的項目"},
		// A failed command whose typed refusal text holds the placeholder: not quoted as the coordinator's reason.
		"a masked refusal text": {hotfixMgrUpFixture(t, "ansible-2.22-masked-adhoc-refusal-text.json"), 2, []string{"central", "coordinator 拒絕回報版本"}, "不引用被遮蔽的 coordinator 訊息"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: tc.doc, exit: tc.exit}}})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			hotfixMgrUpMaskedRefusal(t, err, out, tc.mustNot...)
			if !strings.Contains(err.Error(), tc.say) {
				t.Errorf("the refusal does not say which reading was masked (%q): %v", tc.say, err)
			}
			if !strings.Contains(err.Error(), "整次拒絕、沒有變更任何東西") {
				t.Errorf("the refusal does not say nothing was changed: %v", err)
			}
			if got := h.order(); !equalStrings(got, []string{"ansible"}) {
				t.Fatalf("calls = %q, a masked observation must never lead to a playbook run", got)
			}
		})
	}
}

// The twin: the same observation printed by ansible-core 2.22 with nothing masked is read, and so are a failure
// the coordinator typed and one a vault value did not touch.
func TestHotfixMgrUpObservationReadsWhatIsNotMasked(t *testing.T) {
	t.Run("a 2.22 document with nothing masked", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpFixture(t, "ansible-2.22-adhoc-manager-version-unmasked.json")}}})
		hotfixMgrUpPreviewOnlyFlag = true
		if out, err := h.run(); err != nil {
			t.Fatalf("error = %v\n%s", err, out)
		}
	})
	t.Run("a typed refusal that nothing masked is still quoted", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpFixture(t, "ansible-2.22-adhoc-typed-refusal-unmasked.json"), exit: 2}}})
		hotfixMgrUpForceFlag = true
		_, err := h.run()
		if err == nil || !strings.Contains(err.Error(), "central refused: not now") || strings.Contains(err.Error(), ansible.MaskPlaceholder) {
			t.Fatalf("error = %v", err)
		}
	})
}

// A PLAY RECAP that is masked is "cannot be read", never "no host was processed" and never a pass.
func TestHotfixMgrUpRunPlaybookRefusesAMaskedRecap(t *testing.T) {
	passes := hotfixMgrUpFixture(t, "ansible-2.22-hotfix-outcome-unmasked.txt")
	for name, tc := range map[string]struct{ fixture, say string }{
		// A vault value "PLAY" prints the banner as "<placeholder> RECAP": the anchor is not in the output.
		"a masked banner": {"ansible-2.22-masked-recap-banner.txt", "標題被遮蔽"},
		// A vault value "mgr" prints the manager's name in its recap line as <placeholder>-1.
		"a masked manager name": {"ansible-2.22-masked-manager-host.txt", "內容被遮蔽"},
		// A vault value "2" prints ok=12 changed=12 as ok=1<placeholder> changed=1<placeholder>.
		"a masked count": {"ansible-2.22-masked-recap-changed12.txt", "內容被遮蔽"},
	} {
		fixture := tc.fixture
		for _, phase := range []string{"preview", "apply"} {
			t.Run(name+"/"+phase, func(t *testing.T) {
				cfg := hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}}
				order := []string{"ansible", "playbook:check"}
				if phase == "preview" {
					cfg.previewOut = hotfixMgrUpFixture(t, fixture)
				} else {
					cfg.applyOut = hotfixMgrUpFixture(t, fixture)
					order = append(order, "playbook:apply")
				}
				h := newHotfixMgrUpHarness(t, cfg)
				hotfixMgrUpForceFlag = true
				out, err := h.run()
				hotfixMgrUpMaskedRefusal(t, err, out, "沒有任何主機被處理")
				if !strings.Contains(err.Error(), tc.say) {
					t.Errorf("the refusal does not say which part of the recap was masked (%q): %v", tc.say, err)
				}
				if got := h.order(); !equalStrings(got, order) {
					t.Fatalf("calls = %q, want %q: a masked recap must stop the run where it is read", got, order)
				}
			})
		}
	}
	// The control: the 2.22 capture with nothing masked is read, so the refusals above are about the masking.
	if strings.Contains(passes, ansible.MaskPlaceholder) {
		t.Fatal("the control fixture holds a placeholder")
	}
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{previewOut: strings.NewReplacer("outcome=upgraded", "outcome=planned-upgrade").Replace(passes)})
	hotfixMgrUpPreviewOnlyFlag = true
	if out, err := h.run(); err != nil {
		t.Fatalf("a recap nothing masked: error = %v\n%s", err, out)
	}
}

// The idempotency rerun is judged by changed=0 of the recap and the already-target marker; a masked recap
// stops it with the reason, and a masked marker in any phase is refused by ParseCentralOutcome.
func TestHotfixMgrUpIdempotencyRefusesAMaskedRecap(t *testing.T) {
	adhoc := []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}
	for name, tc := range map[string]struct{ fixture, say string }{
		// changed=0 printed as changed=<placeholder> by a vault value "0": the count of a masked recap is not 0.
		"a masked zero count": {"ansible-2.22-masked-recap-changed0.txt", "內容被遮蔽"},
		"a masked banner":     {"ansible-2.22-masked-recap-banner.txt", "標題被遮蔽"},
		"a masked count":      {"ansible-2.22-masked-recap-changed12.txt", "內容被遮蔽"},
		// A vault value "ignored=0" masks only the last column: the manager's line still reads (ok=3 changed=0), so
		// the run passes hotfixManagerRunPlaybook and it is hotfixManagerRecapChanged that refuses the masked recap.
		"a masked tail (the manager's line reads)": {"ansible-2.22-masked-recap-tail.txt", "changed 數不是真實的"},
	} {
		fixture := tc.fixture
		t.Run(name, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: adhoc, rerunOut: hotfixMgrUpFixture(t, fixture)})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			hotfixMgrUpMaskedRefusal(t, err, out, "沒有 manager mgr-1 的 changed 數", "changed=0（")
			if !strings.Contains(err.Error(), tc.say) {
				t.Errorf("the refusal does not say which part of the recap was masked (%q): %v", tc.say, err)
			}
			if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply", "ansible", "playbook:rerun"}) {
				t.Fatalf("calls = %q", got)
			}
		})
	}
}

func TestHotfixMgrUpRefusesAMaskedOutcomeMarkerInEveryPhase(t *testing.T) {
	adhoc := []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}
	for _, fixture := range []string{"ansible-2.22-masked-outcome-target.txt", "ansible-2.22-masked-outcome-outcome.txt"} {
		t.Run("preview/"+fixture, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: adhoc, previewOut: hotfixMgrUpFixture(t, fixture)})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			hotfixMgrUpMaskedRefusal(t, err, out, "沒有 version-only 的 coordinator 回報")
			if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
				t.Fatalf("calls = %q: a masked preview marker must stop before the apply", got)
			}
		})
		t.Run("apply/"+fixture, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: adhoc, applyOut: hotfixMgrUpFixture(t, fixture)})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			hotfixMgrUpMaskedRefusal(t, err, out, "沒有 version-only 的 coordinator 回報")
			if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply"}) {
				t.Fatalf("calls = %q: a masked apply marker must not be read back as success", got)
			}
		})
	}
}

// hotfixManagerRecapChanged directly: a masked recap is an error and never a count.
func TestHotfixManagerRecapChangedRefusesAMaskedRecap(t *testing.T) {
	for name, tc := range map[string]struct {
		fixture string
		want    int
	}{
		"ansible-2.22-hotfix-recap-changed12-unmasked.txt": {"ansible-2.22-hotfix-recap-changed12-unmasked.txt", 12},
		"ansible-2.22-hotfix-outcome-unmasked.txt":         {"ansible-2.22-hotfix-outcome-unmasked.txt", 0},
		"ansible-recap-manager.txt":                        {"ansible-recap-manager.txt", 0},
	} {
		got, ok, err := hotfixManagerRecapChanged(hotfixMgrUpFixture(t, tc.fixture), "mgr-1")
		if err != nil || !ok || got != tc.want {
			t.Errorf("%s: hotfixManagerRecapChanged = %d, %v, %v; want %d", name, got, ok, err, tc.want)
		}
		_ = name
	}
	if got, ok, err := hotfixManagerRecapChanged(hotfixMgrUpFixture(t, "ansible-recap-no-hosts.txt"), "mgr-1"); err != nil || ok || got != 0 {
		t.Errorf("a recap without the manager = %d, %v, %v; want no count and no error", got, ok, err)
	}
	for _, fixture := range []string{
		"ansible-2.22-masked-recap-changed12.txt", // changed=12 read as 1 once the digits are cut
		"ansible-2.22-masked-recap-changed0.txt",  // changed=0 is the placeholder: not a count, not "no count"
		"ansible-2.22-masked-recap-banner.txt",    // the banner itself is masked: there is no anchor to find
		"ansible-2.22-masked-manager-host.txt",    // the manager's own line names <placeholder>-1
	} {
		got, ok, err := hotfixManagerRecapChanged(hotfixMgrUpFixture(t, fixture), "mgr-1")
		if err == nil || ok || got != 0 {
			t.Errorf("%s: hotfixManagerRecapChanged = %d, %v, %v; want ErrMaskedRecap and no count", fixture, got, ok, err)
		}
	}
}
