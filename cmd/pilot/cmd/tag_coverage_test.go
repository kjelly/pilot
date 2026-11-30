package cmd

// TestSpecPlaybookTagAlignment machine-enforces AGENTS.md §4's tag rule:
// apply-playbook tasks that implement a spec row carry that row's ID as a
// tag (bare `C3` for single-spec playbooks, `<role>-C3` for multi-spec
// ones). Before 2026-07-18 the rule was checked by hand with
// `--list-tags`; this test makes both drift directions fail CI:
//
//   - orphan tag: a row-shaped tag in the playbook that no spec row
//     defines (spec renumbered/removed but the playbook kept the old ID);
//   - uncovered row: a spec row with no correspondingly-tagged task and
//     no entry in the mapping's exempt list (new row added to the spec
//     but the playbook was never taught about it).
//
// Exemptions are a ratchet, not an escape hatch: every exempt row must
// still exist in the spec AND stay uncovered — a stale exemption fails
// the test so the table tracks reality.
//
// Registry layout (kjelly/pilot#348): the entries of specTagMap and
// tagCheckExemptSpecs are not kept in this file. Every spec has its own
// tag_coverage_spec_<spec name, "-" as "_">_test.go (a spec with no apply
// playbook: tag_coverage_exempt_<...>_test.go) whose init() registers it
// with registerSpecTag / registerTagExemptSpec, so a PR that adds a spec
// adds a file instead of a block in the one file every such PR used to
// edit. TestSpecTagMappingRegistryIsOneFilePerSpec keeps that layout.

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kjelly/pilot/internal/spec"
)

// specTagMapping pairs one verification spec with the apply playbook that
// implements it, plus how that playbook namespaces its row tags.
type specTagMapping struct {
	spec     string   // filename under docs/verification/
	playbook string   // filename under playbooks/apply/
	prefixes []string // tag namespaces (`db` => db-C3); empty = bare row IDs
	// exemptRows lists rows deliberately implemented without a dedicated
	// tagged task (satisfied as a side effect of another row's task, or
	// verify-only conditions like "port answers"). Keep the reason short.
	exemptRows map[string]string
	// noRowTags marks playbooks that deliberately do not tag by row ID at
	// all (say why). The orphan check still applies.
	noRowTags string
	// stageTags lists row-shaped tags that are deliberately NOT row IDs
	// (e.g. freeipa-server-replica's R1/R2 promote stages). Each must
	// still exist in the playbook, so the allowance can't go stale.
	stageTags map[string]string
}

// specTagMap is filled by the init() of the tag_coverage_spec_*_test.go files.
var specTagMap []specTagMapping

// Specs with no apply playbook in playbooks/apply/ at all; filled by the init()
// of the tag_coverage_exempt_*_test.go files.
var tagCheckExemptSpecs = map[string]string{}

// tagRegistration records which source file registered which spec, for
// TestSpecTagMappingRegistryIsOneFilePerSpec.
type tagRegistration struct {
	file string // base name of the registering file
	spec string // the spec's file name
}

var (
	specTagRegistrations   []tagRegistration
	tagExemptRegistrations []tagRegistration
)

// registerSpecTag adds one spec->playbook mapping to specTagMap. Call it from
// the init() of tag_coverage_spec_<spec>_test.go, and only there.
func registerSpecTag(m specTagMapping) {
	_, file, _, _ := runtime.Caller(1)
	specTagRegistrations = append(specTagRegistrations, tagRegistration{file: filepath.Base(file), spec: m.spec})
	specTagMap = append(specTagMap, m)
}

// registerTagExemptSpec adds one spec that has no apply playbook, with the
// reason, to tagCheckExemptSpecs. Call it from the init() of
// tag_coverage_exempt_<spec>_test.go, and only there. A second registration
// of the same spec is kept (the guard reports it) instead of replacing the first.
func registerTagExemptSpec(specName, reason string) {
	_, file, _, _ := runtime.Caller(1)
	tagExemptRegistrations = append(tagExemptRegistrations, tagRegistration{file: filepath.Base(file), spec: specName})
	if _, dup := tagCheckExemptSpecs[specName]; !dup {
		tagCheckExemptSpecs[specName] = reason
	}
}

// rowShapedTag matches IDs like C1, R2, C2.5.1 — the shapes spec row IDs
// take — while skipping feature tags (always, dns, freeipa-install, …).
var rowShapedTag = regexp.MustCompile(`^[A-Z]\d+(\.\d+)*$`)

func TestSpecPlaybookTagAlignment(t *testing.T) {
	root := "../../.."
	specDir := filepath.Join(root, "docs", "verification")
	pbDir := filepath.Join(root, "playbooks", "apply")

	// --- mapping completeness: every spec and playbook on disk is either
	// mapped or explicitly exempted, so new files can't dodge the check.
	mappedSpecs := map[string]bool{}
	mappedPBs := map[string]bool{}
	for _, m := range specTagMap {
		mappedSpecs[m.spec] = true
		mappedPBs[m.playbook] = true
	}
	specFiles, err := filepath.Glob(filepath.Join(specDir, "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range specFiles {
		base := filepath.Base(p)
		if !mappedSpecs[base] && tagCheckExemptSpecs[base] == "" {
			t.Errorf("spec %s is neither in specTagMap nor tagCheckExemptSpecs — map it to its apply playbook (or exempt it with a reason)", base)
		}
	}
	pbFiles, err := filepath.Glob(filepath.Join(pbDir, "*-apply.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pbFiles {
		base := filepath.Base(p)
		if !mappedPBs[base] {
			t.Errorf("playbook %s is not in specTagMap — every apply playbook needs a spec (AGENTS.md §3)", base)
		}
	}

	// --- per-mapping alignment.
	for _, m := range specTagMap {
		t.Run(strings.TrimSuffix(m.spec, ".md"), func(t *testing.T) {
			parsed, err := spec.Parse(filepath.Join(specDir, m.spec))
			if err != nil {
				t.Fatalf("parse spec: %v", err)
			}
			rowIDs := map[string]bool{}
			for _, r := range parsed.Rows {
				rowIDs[r.ID] = true
			}
			if len(rowIDs) == 0 {
				t.Fatalf("spec %s has no checklist rows — wrong file in the map?", m.spec)
			}

			tags, err := playbookTags(filepath.Join(pbDir, m.playbook))
			if err != nil {
				t.Fatalf("read playbook tags: %v", err)
			}

			// Orphan check: row-shaped tags must be live spec rows
			// (unless declared as deliberate stage tags).
			for tag := range tags {
				if _, isStage := m.stageTags[tag]; isStage {
					continue
				}
				id, shaped := stripRowTag(tag, m.prefixes)
				if !shaped {
					continue
				}
				if !rowIDs[id] {
					t.Errorf("playbook %s has tag %q but spec %s has no row %q (renumbered or removed row? update the playbook)", m.playbook, tag, m.spec, id)
				}
			}
			// Stage-tag allowances must stay real.
			for tag, why := range m.stageTags {
				if !tags[tag] {
					t.Errorf("stageTags allows %q (%s) but %s no longer has that tag — drop the stale allowance", tag, why, m.playbook)
				}
			}

			if m.noRowTags != "" {
				return
			}

			// Coverage check: every row is tagged somewhere, or exempted.
			for id := range rowIDs {
				covered := false
				for _, cand := range rowTagCandidates(id, m.prefixes) {
					if tags[cand] {
						covered = true
						break
					}
				}
				reason, exempt := m.exemptRows[id]
				switch {
				case !covered && !exempt:
					t.Errorf("spec %s row %s has no tagged task in %s — tag the implementing task (AGENTS.md §4) or exempt it here with a reason", m.spec, id, m.playbook)
				case covered && exempt:
					t.Errorf("spec %s row %s is exempted (%q) but %s now has a tagged task — drop the stale exemption", m.spec, id, reason, m.playbook)
				}
			}
			// Stale-exemption check: exempted rows must still exist.
			for id := range m.exemptRows {
				if !rowIDs[id] {
					t.Errorf("exemptRows lists %s but spec %s has no such row — drop it", id, m.spec)
				}
			}
		})
	}
}

// rowTagCandidates returns the tag spellings that would mark a task as
// implementing the given spec row under the mapping's namespaces.
func rowTagCandidates(id string, prefixes []string) []string {
	if len(prefixes) == 0 {
		return []string{id}
	}
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p + "-" + id
	}
	return out
}

// stripRowTag reports whether tag is row-shaped under the mapping's
// namespaces, returning the bare row ID. Bare mappings accept `C3`;
// prefixed mappings accept `<prefix>-C3` (a bare `C3` in a multi-spec
// playbook is NOT row-shaped for that mapping — the cross-spec collision
// is exactly what the prefixes exist to avoid).
func stripRowTag(tag string, prefixes []string) (id string, ok bool) {
	if len(prefixes) == 0 {
		if rowShapedTag.MatchString(tag) {
			return tag, true
		}
		return "", false
	}
	for _, p := range prefixes {
		if rest, found := strings.CutPrefix(tag, p+"-"); found && rowShapedTag.MatchString(rest) {
			return rest, true
		}
	}
	return "", false
}

// playbookTags collects every string that appears under a `tags:` key
// anywhere in the playbook YAML (task, block, or play level; scalar or
// list form). ansible-playbook --list-tags would be authoritative, but a
// structural walk needs no ansible install and covers the same ground for
// presence checks.
func playbookTags(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	tags := map[string]bool{}
	collectYAMLTags(&doc, tags)
	return tags, nil
}

func collectYAMLTags(n *yaml.Node, out map[string]bool) {
	if n == nil {
		return
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind == yaml.ScalarNode && k.Value == "tags" {
				switch v.Kind {
				case yaml.ScalarNode:
					out[v.Value] = true
				case yaml.SequenceNode:
					for _, item := range v.Content {
						if item.Kind == yaml.ScalarNode {
							out[item.Value] = true
						}
					}
				}
			}
			collectYAMLTags(v, out)
		}
		return
	}
	for _, c := range n.Content {
		collectYAMLTags(c, out)
	}
}
