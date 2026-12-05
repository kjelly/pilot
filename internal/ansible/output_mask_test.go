package ansible

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The placeholder of ansible-core 2.22's secret masking, and what counts as holding it. The row
// that passes and the row that triggers sit side by side (AGENTS.md section 5.12): a value that
// only looks like it ("$REDACTED" with no closing "$", a REDACTED word) is a value.

func TestMasked(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{"the whole value", MaskPlaceholder, true},
		{"a partly masked value", "Welcome-" + MaskPlaceholder + "-1", true},
		{"a masked host name suffix", "ipa-1." + MaskPlaceholder, true},
		{"a masked key inside a longer name", "ipa_" + MaskPlaceholder + "_password", true},
		{"two of them", MaskPlaceholder + MaskPlaceholder, true},
		{"no closing dollar", "$REDACTED", false},
		{"no opening dollar", "REDACTED$", false},
		{"the word alone", "REDACTED", false},
		{"another tool's marker", "[REDACTED]", false},
		{"an ordinary value", "ordinary-value", false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Masked(tc.in); got != tc.want {
				t.Fatalf("Masked(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestMaskedValue(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   any
		want bool
	}{
		{"a masked string", MaskPlaceholder, true},
		{"a partly masked string", "x-" + MaskPlaceholder + "-y", true},
		{"a masked list item", []any{"fine", MaskPlaceholder}, true},
		{"a masked value in a mapping", map[string]any{"inner": MaskPlaceholder}, true},
		{"a masked key of a mapping", map[string]any{"a_" + MaskPlaceholder: "fine"}, true},
		{"a masked value deep down", map[string]any{"a": []any{map[string]any{"b": MaskPlaceholder}}}, true},
		{"an ordinary string", "ordinary-value", false},
		{"a number", float64(4242), false},
		{"a boolean", true, false},
		{"null", nil, false},
		{"an empty string", "", false},
		{"nothing masked in a nested document", map[string]any{"a": []any{"b", float64(1), nil, map[string]any{"c": "d"}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := MaskedValue(tc.in); got != tc.want {
				t.Fatalf("MaskedValue(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// The cause every refusal quotes says what happened and holds no value.
func TestMaskedCauseNamesThePlaceholderAndTheVersion(t *testing.T) {
	if !strings.Contains(MaskedCause, MaskPlaceholder) || !strings.Contains(MaskedCause, "2.22") {
		t.Fatalf("MaskedCause does not name the placeholder and the version: %q", MaskedCause)
	}
}

// repoRoot is the module root: the directory above this package's, which holds go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "go.mod")); err != nil || !strings.HasPrefix(string(data), "module github.com/kjelly/pilot") {
		t.Fatalf("%s is not the module root: %v", root, err)
	}
	return root
}

// placeholderSpellings lists the non-test Go files of the module under root that spell the
// placeholder, with the number of times each does. testdata, hidden directories and every
// directory with a go.mod of its own (the gitignored tmp/ scratch module) are not the module's code.
func placeholderSpellings(t *testing.T, root string) map[string]int {
	t.Helper()
	found := map[string]int{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			if d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if n := strings.Count(string(data), MaskPlaceholder); n > 0 {
			rel, _ := filepath.Rel(root, path)
			found[filepath.ToSlash(rel)] = n
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// The placeholder is one constant (AGENTS.md section 5.7): a reader that spells the literal itself
// is a second copy that nothing keeps equal to Ansible's, and a copy that drifts reads a masked
// value as real again. Every non-test Go file of the module is scanned.
func TestMaskPlaceholderIsSpelledOnce(t *testing.T) {
	got := placeholderSpellings(t, repoRoot(t))
	if len(got) != 1 || got["internal/ansible/output_mask.go"] != 1 {
		t.Fatalf("non-test Go files that spell the placeholder (file: times) = %v, want only internal/ansible/output_mask.go once: use ansible.MaskPlaceholder or ansible.Masked", got)
	}
}

// The check above would be vacuous if it could not fail: a copy of the module with a file that
// spells the literal is reported, and so is a second spelling in the constant's own file.
func TestMaskPlaceholderSpellingCheckFindsACopy(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("internal/ansible/output_mask.go", "package ansible\nconst MaskPlaceholder = \""+MaskPlaceholder+"\"\n")
	write("internal/x/reader.go", "package x\nfunc masked(s string) bool { return s == \""+MaskPlaceholder+"\" }\n")
	write("internal/x/reader_test.go", "package x\nvar fixture = \""+MaskPlaceholder+"\"\n")
	write("cmd/y/testdata/capture.go", "package testdata\nvar capture = \""+MaskPlaceholder+"\"\n")
	write("tmp/z/scratch.go", "package z\nvar scratch = \""+MaskPlaceholder+"\"\n")
	write("tmp/go.mod", "module scratch\n")
	got := placeholderSpellings(t, root)
	if got["internal/x/reader.go"] != 1 || got["internal/ansible/output_mask.go"] != 1 || len(got) != 2 {
		t.Fatalf("found %v: want the reader and the constant, and neither a test file, testdata nor the tmp module", got)
	}
}

// DecodeResult decodes one host's JSON result unless a KEY of it is masked (issue #455): the
// keys of the real 2.22 captures in internal/tools/testdata/ansible-masked are spelled the way
// Ansible printed them. A masked VALUE is not the helper's to refuse (a vault value of 2 masks the
// 2s of a timestamp that nothing reads); the callers check the values they read.
func TestDecodeResult(t *testing.T) {
	type result struct {
		Stdout string `json:"stdout"`
		RC     *int   `json:"rc"`
		Failed bool   `json:"failed"`
		Start  string `json:"start"`
	}
	p := MaskPlaceholder
	for _, tc := range []struct {
		name    string
		raw     string
		masked  bool
		wantErr bool
		want    result
	}{
		{"nothing masked", `{"stdout":"2","rc":0,"failed":false,"start":"2026-12-05 07:20:51.094790"}`, false, false, result{Stdout: "2", RC: intPtr(0), Start: "2026-12-05 07:20:51.094790"}},
		{"a masked key", `{"` + p + `":"2","rc":0}`, true, true, result{}},
		{"the key of a lines field", `{"stdout":"2","` + p + `_lines":["2"]}`, true, true, result{}},
		{"a partly masked key", `{"std` + p + `":"2","rc":0}`, true, true, result{}},
		{"a key masked at its start", `{"` + p + `out":"2","rc":0}`, true, true, result{}},
		{"a collision suffix", `{"` + p + `":"2","` + p + ` (2)":"ERR","rc":0}`, true, true, result{}},
		{"a key that is not one the decoder reads", `{"stdout":"2","` + p + `":true,"rc":0}`, true, true, result{}},
		{"only a masked value", `{"stdout":"0","rc":0,"start":"` + p + `0` + p + `6-1` + p + `-05"}`, false, false, result{Stdout: "0", RC: intPtr(0), Start: p + "0" + p + "6-1" + p + "-05"}},
		{"a masked value that is the whole stdout", `{"stdout":"` + p + `","rc":0}`, false, false, result{Stdout: p, RC: intPtr(0)}},
		{"a masked key below the top level is a value's own business", `{"stdout":"2","invocation":{"` + p + `":1},"rc":0}`, false, false, result{Stdout: "2", RC: intPtr(0)}},
		{"null decodes to the zero value, as it always did", `null`, false, false, result{}},
		{"an array is the decoder's error, not a masked key", `[1]`, false, true, result{}},
		{"not JSON is the decoder's error", `{"stdout":`, false, true, result{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got result
			err := DecodeResult(json.RawMessage(tc.raw), &got)
			if tc.wantErr != (err != nil) {
				t.Fatalf("DecodeResult(%s) error = %v, want error: %v", tc.raw, err, tc.wantErr)
			}
			if errors.Is(err, ErrMaskedResultKey) != tc.masked {
				t.Fatalf("DecodeResult(%s) error = %v, ErrMaskedResultKey: %v, want %v", tc.raw, err, errors.Is(err, ErrMaskedResultKey), tc.masked)
			}
			if err == nil && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("DecodeResult(%s) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

func intPtr(n int) *int { return &n }

func TestErrMaskedResultKeySaysWhyAndWhatToDo(t *testing.T) {
	for _, want := range []string{MaskPlaceholder, "field name", "ansible-core 2.22", "ansible-core 2.19"} {
		if !strings.Contains(ErrMaskedResultKey.Error(), want) {
			t.Errorf("the message %q does not say %q", ErrMaskedResultKey.Error(), want)
		}
	}
}
