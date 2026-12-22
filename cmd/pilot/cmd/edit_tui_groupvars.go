// edit_tui_groupvars.go implements the group_vars/ screens of the
// `pilot edit` router (edit_tui.go) — file picker (including "create
// from example") and the key-list editor built on internal/groupvars'
// already-clean Doc/Entry API.
package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/kjelly/pilot/internal/groupvars"
	"github.com/kjelly/pilot/internal/inventory"
	"github.com/kjelly/pilot/internal/tui"
)

// pushGroupVarsFilePicker lists group_vars files under <dir>/group_vars
// — the actual settings files being edited — but always offers to
// seed a missing one from the fixed, CWD-relative
// group_vars/*.example.yml templates (same split as inventory.go's
// copyMissingGroupVars: the shipped example templates live in one
// fixed place; the files this wizard reads/writes follow --dir).
//
// The "➕ 從範例建立" list is narrowed to roles actually used in this
// workspace's hosts.yml (best-effort: hosts.yml might not exist yet, e.g.
// group_vars/ was opened straight from the top menu, in which case nothing
// is filtered) — an already-existing file is always still listed and
// editable regardless of current role usage, since it may predate a roster
// change and a human already chose to create it.
//
// Every role keeps all of its settings in the one flat group_vars/<stem>.yml
// file (docs/verification/dns.md §3.5 P1): a group_vars/<stem>/ directory
// next to it makes Ansible ignore the file entirely, so the picker warns
// about any such pair (inventory.ShadowedVarsFiles) instead of offering to
// edit a file whose values would never take effect unnoticed.
func pushGroupVarsFilePicker(r *editRouterModel, dir, banner string) tea.Cmd {
	targetDir := filepath.Join(dir, "group_vars")
	exampleDir := "group_vars"

	existing, missingExamples, err := scanGroupVars(targetDir, exampleDir)
	if err != nil {
		r.err = err
		return nil
	}

	hf := tryLoadHostsFile(dir)
	if hf != nil {
		missingExamples = filterStemsToUsedRoles(missingExamples, hf)
	}

	shadows, err := inventory.ShadowedVarsFiles(dir)
	if err != nil {
		r.err = err
		return nil
	}
	for _, sh := range shadows {
		note := fmt.Sprintf("⚠️  %s 不會生效：同名目錄 %s/ 存在時，Ansible 只載入目錄。請把檔案內容併入目錄，或移除目錄。", sh.File, sh.Dir)
		if banner == "" {
			banner = note
		} else {
			banner += "\n" + note
		}
	}

	// An openable file's own workspace-relative name is its stable identity —
	// it is exactly what the callback joins onto targetDir — so it is also the
	// row's Choice.ID. The "create from example" rows describe an action on a
	// file that does not exist yet, so they are namespaced under this screen to
	// keep them distinct from the openable rows.
	choices := make([]tui.Choice, 0, len(existing)+len(missingExamples)+1)
	for _, f := range existing {
		choices = append(choices, tui.Choice{ID: f, Label: "📝 " + f})
	}
	for _, stem := range missingExamples {
		choices = append(choices, tui.Choice{
			ID:    "group_vars.files.create:" + stem,
			Label: fmt.Sprintf("➕ 從範例建立 %s.yml", stem),
		})
	}
	choices = append(choices, tui.Choice{ID: "group_vars.files.back", Label: "↩  返回"})

	title := fmt.Sprintf("選一個 %s 底下的檔案", targetDir)
	spec := tui.SelectSpec{ScreenID: "group_vars.files", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors the trailing "↩ 返回" item.
			return pushTopMenu(r, dir, "")
		}
		idx := m.Selected()
		switch {
		case idx == len(choices)-1:
			return pushTopMenu(r, dir, "")
		case idx < len(existing):
			return pushGroupVarsEditor(r, dir, filepath.Join(targetDir, existing[idx]), "")
		default:
			stem := missingExamples[idx-len(existing)]
			src := filepath.Join(exampleDir, stem+".example.yml")
			dst := filepath.Join(targetDir, stem+".yml")
			data, rerr := os.ReadFile(src)
			if rerr != nil {
				r.err = fmt.Errorf("read %s: %w", src, rerr)
				return nil
			}
			data = autofillCrossRoleHostVars(dir, hf, data)
			if err := validateVarsDocument(dst, data); err != nil {
				r.err = err
				return nil
			}
			if merr := os.MkdirAll(targetDir, 0o755); merr != nil {
				r.err = fmt.Errorf("mkdir %s: %w", targetDir, merr)
				return nil
			}
			if werr := os.WriteFile(dst, data, 0o644); werr != nil {
				r.err = fmt.Errorf("write %s: %w", dst, werr)
				return nil
			}
			return pushGroupVarsEditor(r, dir, dst, fmt.Sprintf("已從 %s 建立 %s", src, dst))
		}
	})
}

// tryLoadHostsFile best-effort loads <dir>/hosts.yml for the role-usage
// filtering/autofill above — nil (not an error) if it doesn't exist yet or
// fails to parse, since group_vars/ can legitimately be edited before
// hosts.yml exists at all.
func tryLoadHostsFile(dir string) *inventory.HostsFile {
	data, err := os.ReadFile(filepath.Join(dir, "hosts.yml"))
	if err != nil {
		return nil
	}
	hf, err := inventory.Parse(data)
	if err != nil {
		return nil
	}
	return hf
}

// filterStemsToUsedRoles keeps only the stems that correspond to a role
// actually assigned to some host in hf.
func filterStemsToUsedRoles(stems []string, hf *inventory.HostsFile) []string {
	used := make(map[string]bool)
	for _, stem := range inventory.GroupVarsStemsForRoles(inventory.UsedRoles(hf)) {
		used[stem] = true
	}
	out := make([]string, 0, len(stems))
	for _, stem := range stems {
		if used[stem] {
			out = append(out, stem)
		}
	}
	return out
}

// groupVarsAutoHostVars is the cross-role host-pointer catalog consulted
// when scaffolding a brand-new group_vars/<stem>.yml from its .example.yml
// template: the same Var/Group pairs `pilot deploy`'s -e auto-detection
// already trusts (siteAutoHostVars, deploy_catalog.go), plus
// freeipa_server_ip (role freeipa-server) — a group_vars-only setting that
// never appears as a deploy-time -e, so it isn't in that catalog.
func groupVarsAutoHostVars() []autoHostVar {
	return append([]autoHostVar{
		{Var: "freeipa_server_ip", Group: "freeipa-server", Label: "FreeIPA server"},
	}, siteAutoHostVars()...)
}

// resolveSingleRoleHostEntry returns the sole host in hf carrying role, or
// (nil, false) if zero or more than one host has it — an ambiguous match is
// left blank for a human to fill in rather than guessed. Split out from
// resolveSingleRoleHost so fqdnForRoleHost can inspect the matched host's
// own Roles (e.g. freeipa-client membership) without re-walking hf.Hosts.
func resolveSingleRoleHostEntry(hf *inventory.HostsFile, role string) (*inventory.Host, bool) {
	if hf == nil {
		return nil, false
	}
	var match *inventory.Host
	for i := range hf.Hosts {
		if !hasRole(hf.Hosts[i].Roles, role) {
			continue
		}
		if match != nil {
			return nil, false // ambiguous: more than one candidate host
		}
		match = &hf.Hosts[i]
	}
	if match == nil || match.AnsibleHost == "" {
		return nil, false
	}
	return match, true
}

// resolveSingleRoleHost returns the sole host in hf carrying role, or
// ("", false) if zero or more than one host has it — an ambiguous match is
// left blank for a human to fill in rather than guessed.
func resolveSingleRoleHost(hf *inventory.HostsFile, role string) (string, bool) {
	match, ok := resolveSingleRoleHostEntry(hf, role)
	if !ok {
		return "", false
	}
	return match.AnsibleHost, true
}

// readFreeIPADomain returns the workspace's configured freeipa_domain — the
// zone fqdnForRoleHost needs to turn a resolved hostname into a resolvable
// FQDN — by reading group_vars/freeipa.yml the same line-oriented way
// groupVarsKeyAlreadyConfigured does. A missing file means no FreeIPA role
// is even part of this workspace (so no host could pass the freeipa-client
// check either), which the empty return communicates as "ineligible" to
// every caller. A present file with the key left at its commented-out
// example value falls back to the same default every apply playbook
// already assumes (freeipa-client-apply.yml's
// `freeipa_domain | default('ipa.pilot.internal')`).
func readFreeIPADomain(baseDir string) string {
	data, err := os.ReadFile(filepath.Join(baseDir, "group_vars", "freeipa.yml"))
	if err != nil {
		return ""
	}
	for _, entry := range groupvars.Parse(data).Entries() {
		if entry.Key == "freeipa_domain" && entry.Active && strings.TrimSpace(entry.Value) != "" {
			return strings.TrimSpace(entry.Value)
		}
	}
	return "ipa.pilot.internal"
}

// fqdnForRoleHost is autofillCrossRoleHostVars's FQDN-upgrade counterpart
// to resolveSingleRoleHost: it upgrades role's resolved host to its
// FreeIPA FQDN only when doing so is safe — role's sole host is itself
// enrolled as freeipa-client (so it actually has an A record) and every
// host in the whole fleet is enrolled as freeipa-dns-client. The
// fleet-wide (rather than per-consumer-group) check is deliberate: a
// freshly scaffolded group_vars file doesn't pin down which host will end
// up reading this value, unlike deploy.go's fqdnForGroupHost where the
// consumer group is already known.
func fqdnForRoleHost(hf *inventory.HostsFile, role, baseDir string) (fqdn string, ok bool) {
	match, ok := resolveSingleRoleHostEntry(hf, role)
	if !ok || !hasRole(match.Roles, freeipaClientGroup) {
		return "", false
	}
	for i := range hf.Hosts {
		if !hasRole(hf.Hosts[i].Roles, freeipaDNSClientGroup) {
			return "", false
		}
	}
	domain := readFreeIPADomain(baseDir)
	if domain == "" {
		return "", false
	}
	return match.Name + "." + domain, true
}

// autofillCrossRoleHostVars pre-fills any commented-out example line whose
// key is a known cross-role host pointer (groupVarsAutoHostVars) and whose
// target role resolves unambiguously in hf — the one case safe to write for
// real, since the value is fully derived, not guessed. Every other line —
// including that same key when its role is ambiguous or absent — is left
// exactly as the shipped example wrote it. baseDir is the workspace root
// (used to look up freeipa_domain for the IP->FQDN upgrade — see
// fqdnForRoleHost); pass "" where no real workspace exists yet, which just
// keeps every upgrade ineligible and falls back to the plain IP.
func autofillCrossRoleHostVars(baseDir string, hf *inventory.HostsFile, data []byte) []byte {
	if hf == nil {
		return data
	}
	doc := groupvars.Parse(data)
	for _, entry := range doc.Entries() {
		// An active non-empty value is a user override. An empty value has no
		// usable destination and can safely receive an unambiguous inventory
		// default, just like an inactive example line.
		if entry.Active && strings.TrimSpace(entry.Value) != "" {
			continue
		}
		for _, av := range groupVarsAutoHostVars() {
			if av.Var != entry.Key {
				continue
			}
			if !noFQDNUpgradeVars[av.Var] {
				if fqdn, ok := fqdnForRoleHost(hf, av.Group, baseDir); ok {
					_ = doc.SetValueWith(entry.Line, fqdn, derivedValuePolicy)
					continue
				}
			}
			if host, ok := resolveSingleRoleHost(hf, av.Group); ok {
				_ = doc.SetValueWith(entry.Line, host, derivedValuePolicy)
			}
		}
	}
	return doc.Bytes()
}

// groupVarsFilesInWorkspace lists every real (non-`.example.yml`)
// group_vars/*.yml file under dir (the workspace root) — the same file set
// pilot edit's file picker offers for editing.
func groupVarsFilesInWorkspace(dir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "group_vars", "*.yml"))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if strings.HasSuffix(m, ".example.yml") {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// groupVarsKeyAlreadyConfigured reports whether key already has a real,
// active value in every group_vars/*.yml file that mentions it at all —
// i.e. whether pilot deploy's "偵測到...這次要用它嗎？" auto-detect prompt
// for this var would be entirely redundant. A key absent from every
// group_vars file is NOT considered configured (nothing to trust yet, fall
// back to the existing prompt).
func groupVarsKeyAlreadyConfigured(dir, key string) (bool, error) {
	files, err := groupVarsFilesInWorkspace(dir)
	if err != nil {
		return false, err
	}
	found := false
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return false, err
		}
		for _, entry := range groupvars.Parse(data).Entries() {
			if entry.Key != key {
				continue
			}
			found = true
			if !entry.Active || strings.TrimSpace(entry.Value) == "" {
				return false, nil
			}
		}
	}
	return found, nil
}

// persistAutoHostVarToGroupVars writes value into key's line in every
// group_vars/*.yml file that already has key as an entry (active or still
// commented-out), activating/overwriting it in place — same "one real
// value pilot can already see" motivation as autofillCrossRoleHostVars,
// just triggered after a deploy actually succeeds using that value rather
// than at file-creation time, so it also covers a workspace whose
// group_vars were instead backfilled via `pilot inventory generate`'s
// verbatim-copy path (which does not call autofillCrossRoleHostVars).
// Called only post-success: what's being persisted is proven-good, and
// groupVarsKeyAlreadyConfigured will see it configured on the next run.
func persistAutoHostVarToGroupVars(out io.Writer, dir, key, value string) error {
	files, err := groupVarsFilesInWorkspace(dir)
	if err != nil {
		return err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		doc := groupvars.Parse(data)
		changed := false
		for _, entry := range doc.Entries() {
			if entry.Key != key || (entry.Active && entry.Value == value) {
				continue
			}
			if err := doc.SetValueWith(entry.Line, value, derivedValuePolicy); err != nil {
				return fmt.Errorf("set %s in %s: %w", key, f, err)
			}
			changed = true
		}
		if !changed {
			continue
		}
		if err := os.WriteFile(f, doc.Bytes(), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", f, err)
		}
		fmt.Fprintf(out, "ℹ️  已將 %s=%s 寫入 %s，下次不用再問\n", key, value, f)
	}
	return nil
}

func pushGroupVarsEditor(r *editRouterModel, dir, path, banner string) tea.Cmd {
	data, err := os.ReadFile(path)
	if err != nil {
		r.err = fmt.Errorf("read %s: %w", path, err)
		return nil
	}
	doc := groupvars.Parse(data)
	return pushGroupVarsEditorScreen(r, dir, path, doc, false, banner)
}

func pushGroupVarsEditorScreen(r *editRouterModel, dir, path string, doc *groupvars.Doc, dirty bool, banner string) tea.Cmd {
	if err := validateVarsDocument(path, doc.Bytes()); err != nil {
		r.err = err
		return nil
	}
	entries := doc.Entries()
	listEntries := doc.ListEntries()
	// A group_vars key is its own stable identity (it is the YAML key this row
	// edits), so it is also the row's Choice.ID — the label additionally embeds
	// the live value and set/unset state, which change on every edit.
	choices := make([]tui.Choice, 0, len(entries)+len(listEntries)+2)
	for _, e := range entries {
		state := "已設定"
		if !e.Active {
			state = "未設定，使用內建預設"
		}
		choices = append(choices, tui.Choice{
			ID:    e.Key,
			Label: fmt.Sprintf("%s = %s  [%s]", e.Key, e.Value, state),
		})
	}
	for _, e := range listEntries {
		state := "已設定"
		if !e.Active {
			state = "未設定，使用內建預設"
		}
		choices = append(choices, tui.Choice{
			ID:    e.Key,
			Label: fmt.Sprintf("%s = [%s]  [%s]", e.Key, strings.Join(e.Values, ", "), state),
		})
	}
	// An older workspace copy of this file has no line at all for a setting
	// its .example.yml gained later, and the editor can only edit lines that
	// exist — offer to append those (commented out, so nothing changes until
	// the user edits one; docs/verification/dns.md §3.5 P3). Never applied
	// unless chosen, and like every other edit it is only written on save.
	example, exampleSrc := loadGroupVarsExample(path)
	var missing []string
	if example != nil {
		missing = doc.MissingKeysFrom(example)
	}
	if len(missing) > 0 {
		choices = append(choices, tui.Choice{
			ID:    "group_vars.entries.backfill",
			Label: fmt.Sprintf("➕ 從範例補上缺少的設定（%d 項）", len(missing)),
		})
	}
	choices = append(choices,
		tui.Choice{ID: "group_vars.entries.save", Label: "💾 存檔並離開"},
		tui.Choice{ID: "group_vars.entries.discard", Label: "🚪 不存檔離開"},
	)

	// A block-scalar key (e.g. alertmanager_config: |) or a flow-map key
	// (e.g. "labels: {a: 1}") is deliberately never offered as an item
	// above — Entries() excludes both because editing them here would
	// corrupt the file (see groupvars.Doc.Entries). Surface them instead
	// of silently disappearing. Flow lists get their own editable rows
	// below instead of this note — see ListEntries().
	if keys := doc.BlockScalarKeys(); len(keys) > 0 {
		note := fmt.Sprintf("ℹ️  %s 是多行 YAML 設定，pilot edit 不支援在這裡編輯，請直接改檔案 %s。", strings.Join(keys, "、"), path)
		if banner == "" {
			banner = note
		} else {
			banner += "\n" + note
		}
	}
	var mapKeys []string
	for _, k := range append(doc.FlowMapKeys(), doc.BlockMapKeys()...) {
		if k == prometheusAnnotationLabelsKey {
			note := "ℹ️  prometheus_host_annotation_labels 請用頂層選單的「Prometheus 主機註解 labels」編輯(會檢查 label 名稱與保留字)。"
			if banner == "" {
				banner = note
			} else {
				banner += "\n" + note
			}
			continue
		}
		mapKeys = append(mapKeys, k)
	}
	if keys := mapKeys; len(keys) > 0 {
		note := fmt.Sprintf("ℹ️  %s 是巢狀設定(map)，pilot edit 不支援在這裡編輯，請直接改檔案 %s。", strings.Join(keys, "、"), path)
		if banner == "" {
			banner = note
		} else {
			banner += "\n" + note
		}
	}

	title := fmt.Sprintf("編輯 %s", path)
	spec := tui.SelectSpec{ScreenID: "group_vars.entries", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors "🚪 不存檔離開" exactly, including its dirty gate.
			if !dirty {
				return pushGroupVarsFilePicker(r, dir, "")
			}
			return pushConfirmDiscardGroupVars(r, dir, path, doc)
		}
		idx := m.Selected()
		switch choices[idx].ID {
		case "group_vars.entries.save":
			if err := validateVarsDocument(path, doc.Bytes()); err != nil {
				r.err = err
				return nil
			}
			if err := os.WriteFile(path, doc.Bytes(), 0o644); err != nil {
				r.err = fmt.Errorf("write %s: %w", path, err)
				return nil
			}
			return pushGroupVarsFilePicker(r, dir, fmt.Sprintf("✅ 已存檔 %s", path))
		case "group_vars.entries.discard":
			if !dirty {
				return pushGroupVarsFilePicker(r, dir, "")
			}
			return pushConfirmDiscardGroupVars(r, dir, path, doc)
		case "group_vars.entries.backfill":
			appended := doc.AppendMissingFrom(example)
			return pushGroupVarsEditorScreen(r, dir, path, doc, true, fmt.Sprintf(
				"已從 %s 補上 %s（以註解形式加入，仍使用內建預設；存檔後生效）", exampleSrc, strings.Join(appended, "、")))
		}
		if idx < len(entries) {
			return pushGroupVarsEntryMenu(r, dir, path, doc, entries[idx], dirty)
		}
		return pushGroupVarsListEntryMenu(r, dir, path, doc, listEntries[idx-len(entries)], dirty)
	})
}

// loadGroupVarsExample loads the shipped group_vars/<stem>.example.yml for
// the workspace file at path (same fixed, CWD-relative example directory as
// pushGroupVarsFilePicker), or nil when the stem has no example or path is
// itself that example file.
func loadGroupVarsExample(path string) (*groupvars.Doc, string) {
	stem, ok := strings.CutSuffix(filepath.Base(path), ".yml")
	if !ok || strings.HasSuffix(stem, ".example") {
		return nil, ""
	}
	src := filepath.Join("group_vars", stem+".example.yml")
	if absSrc, err := filepath.Abs(src); err == nil {
		if absPath, err := filepath.Abs(path); err == nil && absSrc == absPath {
			return nil, ""
		}
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return nil, ""
	}
	return groupvars.Parse(data), src
}

func pushConfirmDiscardGroupVars(r *editRouterModel, dir, path string, doc *groupvars.Doc) tea.Cmd {
	spec := tui.ConfirmSpec{ScreenID: "confirm.discard", Title: "有未存檔的修改，確定要放棄離開嗎？", Default: false}
	return r.transitionTo(r.uiFactory().Confirm(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.ConfirmScreen)
		if m.Value() {
			return pushGroupVarsFilePicker(r, dir, "")
		}
		return pushGroupVarsEditorScreen(r, dir, path, doc, true, "")
	})
}

func pushGroupVarsEntryMenu(r *editRouterModel, dir, path string, doc *groupvars.Doc, e groupvars.Entry, dirty bool) tea.Cmd {
	title := fmt.Sprintf("%s 目前值：%s", e.Key, e.Value)
	banner := ""
	if e.Description != "" {
		banner = "──────────────────────────────────\n" + e.Description + "\n──────────────────────────────────"
	}
	choices := []tui.Choice{
		{ID: "group_vars.entry_action.edit", Label: "修改值"},
		{ID: "group_vars.entry_action.reset", Label: "還原成內建預設(取消設定)"},
		{ID: "group_vars.entry_action.back", Label: "返回"},
	}
	spec := tui.SelectSpec{ScreenID: "group_vars.entry_action", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors "返回" (case 2).
			return pushGroupVarsEditorScreen(r, dir, path, doc, dirty, "")
		}
		switch m.Selected() {
		case 0:
			return pushGroupVarsEditValue(r, dir, path, doc, e, dirty)
		case 1:
			if err := doc.CommentOut(e.Line); err != nil {
				r.err = err
				return nil
			}
			return pushGroupVarsEditorScreen(r, dir, path, doc, true, "")
		case 2:
			return pushGroupVarsEditorScreen(r, dir, path, doc, dirty, "")
		}
		return nil
	})
}

func pushGroupVarsEditValue(r *editRouterModel, dir, path string, doc *groupvars.Doc, e groupvars.Entry, dirty bool) tea.Cmd {
	label := fmt.Sprintf("%s 的新值", e.Key)
	spec := tui.InputSpec{Title: label, Default: e.Value, Secret: inventorySecretPolicy().SensitiveKey(e.Key), Validate: func(value string) error { return validateVarsValue(path, e.Key, value) }}
	return r.transitionTo(r.uiFactory().Input(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushGroupVarsEntryMenu(r, dir, path, doc, e, dirty)
		}
		if err := doc.SetValueWith(e.Line, m.Value(), r.literalPolicy(path)); err != nil {
			r.err = err
			return nil
		}
		return pushGroupVarsEditorScreen(r, dir, path, doc, true, "")
	})
}

// ---- flow-list ("key: [a, b]") entries ------------------------------------
//
// Every mutation (add/remove/edit an item) returns straight to
// pushGroupVarsEditorScreen for a fresh re-render, the same convention the
// scalar entry flow above already uses (pushGroupVarsEditValue does the
// same) — it avoids ever holding a stale groupvars.ListEntry across a
// SetList call, since Entry.Line stays valid (SetList only ever rewrites
// that one line) but .Values would otherwise go stale.

func pushGroupVarsListEntryMenu(r *editRouterModel, dir, path string, doc *groupvars.Doc, e groupvars.ListEntry, dirty bool) tea.Cmd {
	title := fmt.Sprintf("%s 目前有 %d 個項目：[%s]", e.Key, len(e.Values), strings.Join(e.Values, ", "))
	banner := ""
	if e.Description != "" {
		banner = "──────────────────────────────────\n" + e.Description + "\n──────────────────────────────────"
	}
	choices := []tui.Choice{
		{ID: "group_vars.list_entry_action.edit_items", Label: "編輯清單項目"},
		{ID: "group_vars.list_entry_action.reset", Label: "還原成內建預設(取消設定)"},
		{ID: "group_vars.list_entry_action.back", Label: "返回"},
	}
	spec := tui.SelectSpec{ScreenID: "group_vars.list_entry_action", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors "返回" (case 2).
			return pushGroupVarsEditorScreen(r, dir, path, doc, dirty, "")
		}
		switch m.Selected() {
		case 0:
			return pushGroupVarsListItemsMenu(r, dir, path, doc, e, dirty)
		case 1:
			if err := doc.CommentOut(e.Line); err != nil {
				r.err = err
				return nil
			}
			return pushGroupVarsEditorScreen(r, dir, path, doc, true, "")
		case 2:
			return pushGroupVarsEditorScreen(r, dir, path, doc, dirty, "")
		}
		return nil
	})
}

func pushGroupVarsListItemsMenu(r *editRouterModel, dir, path string, doc *groupvars.Doc, e groupvars.ListEntry, dirty bool) tea.Cmd {
	// A flow-list row has no name field of its own; the item's value IS its
	// identity (same reasoning as a roster user's ssh_keys.values), and unlike
	// a positional ID it keeps designating the same item after a sibling is
	// removed.
	choices := make([]tui.Choice, 0, len(e.Values)+2)
	for _, v := range e.Values {
		choices = append(choices, tui.Choice{ID: v, Label: v})
	}
	choices = append(choices,
		tui.Choice{ID: "group_vars.list_items.add", Label: "➕ 新增項目"},
		tui.Choice{ID: "group_vars.list_items.back", Label: "↩  返回"},
	)

	title := fmt.Sprintf("%s 的項目", e.Key)
	spec := tui.SelectSpec{ScreenID: "group_vars.list_items", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors the trailing "↩ 返回" item.
			return pushGroupVarsListEntryMenu(r, dir, path, doc, e, dirty)
		}
		idx := m.Selected()
		switch {
		case idx == len(choices)-1:
			return pushGroupVarsListEntryMenu(r, dir, path, doc, e, dirty)
		case idx == len(choices)-2:
			return pushGroupVarsAddListItem(r, dir, path, doc, e, dirty)
		default:
			return pushGroupVarsListItemAction(r, dir, path, doc, e, idx, dirty)
		}
	})
}

func pushGroupVarsAddListItem(r *editRouterModel, dir, path string, doc *groupvars.Doc, e groupvars.ListEntry, dirty bool) tea.Cmd {
	spec := tui.InputSpec{Title: "新項目的值", Secret: inventorySecretPolicy().SensitiveKey(e.Key), Validate: func(value string) error { return validateVarsValue(path, e.Key, value) }}
	return r.transitionTo(r.uiFactory().Input(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushGroupVarsListItemsMenu(r, dir, path, doc, e, dirty)
		}
		newValues := append(append([]string{}, e.Values...), m.Value())
		if err := doc.SetListWith(e.Line, newValues, r.literalPolicy(path)); err != nil {
			r.err = err
			return nil
		}
		return pushGroupVarsEditorScreen(r, dir, path, doc, true, "")
	})
}

func pushGroupVarsListItemAction(r *editRouterModel, dir, path string, doc *groupvars.Doc, e groupvars.ListEntry, itemIdx int, dirty bool) tea.Cmd {
	title := fmt.Sprintf("%s 項目：%s", e.Key, e.Values[itemIdx])
	choices := []tui.Choice{
		{ID: "group_vars.list_item_action.edit", Label: "修改值"},
		{ID: "group_vars.list_item_action.remove", Label: "移除"},
		{ID: "group_vars.list_item_action.back", Label: "返回"},
	}
	spec := tui.SelectSpec{ScreenID: "group_vars.list_item_action", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors "返回" (case 2).
			return pushGroupVarsListItemsMenu(r, dir, path, doc, e, dirty)
		}
		switch m.Selected() {
		case 0:
			return pushGroupVarsEditListItemValue(r, dir, path, doc, e, itemIdx, dirty)
		case 1:
			newValues := append(append([]string{}, e.Values[:itemIdx]...), e.Values[itemIdx+1:]...)
			if err := doc.SetListWith(e.Line, newValues, r.literalPolicy(path)); err != nil {
				r.err = err
				return nil
			}
			return pushGroupVarsEditorScreen(r, dir, path, doc, true, "")
		case 2:
			return pushGroupVarsListItemsMenu(r, dir, path, doc, e, dirty)
		}
		return nil
	})
}

func pushGroupVarsEditListItemValue(r *editRouterModel, dir, path string, doc *groupvars.Doc, e groupvars.ListEntry, itemIdx int, dirty bool) tea.Cmd {
	label := fmt.Sprintf("%s 第 %d 項的新值", e.Key, itemIdx+1)
	spec := tui.InputSpec{Title: label, Default: e.Values[itemIdx], Secret: inventorySecretPolicy().SensitiveKey(e.Key), Validate: func(value string) error { return validateVarsValue(path, e.Key, value) }}
	return r.transitionTo(r.uiFactory().Input(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushGroupVarsListItemAction(r, dir, path, doc, e, itemIdx, dirty)
		}
		newValues := append([]string{}, e.Values...)
		newValues[itemIdx] = m.Value()
		if err := doc.SetListWith(e.Line, newValues, r.literalPolicy(path)); err != nil {
			r.err = err
			return nil
		}
		return pushGroupVarsEditorScreen(r, dir, path, doc, true, "")
	})
}
