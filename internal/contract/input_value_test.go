package contract

import (
	"encoding/json"
	"math"
	"testing"
)

func TestValueMatchesType(t *testing.T) {
	cases := []struct {
		typ   string
		value any
		want  bool
	}{
		// ansible-inventory --list JSON, YAML-decoded -e, quoted group_vars.
		{"integer", float64(2514), true},
		{"integer", 2514, true},
		{"integer", "2514", true},
		{"integer", json.Number("2514"), true},
		{"integer", int64(-1), true},
		{"integer", "-1", true},
		{"integer", 14.5, false},
		{"integer", "14.5", false},
		{"integer", json.Number("14.5"), false},
		{"integer", "fourteen", false},
		{"integer", "", false},
		{"integer", " 14", false},
		{"integer", nil, false},
		{"integer", true, false},
		{"integer", []any{float64(14)}, false},
		{"integer", math.NaN(), false},
		{"integer", math.Inf(1), false},
		{"string", "/var/log/siem", true},
		{"string", float64(2514), false},
		{"duration", "15s", true},
		{"boolean", true, true},
		{"boolean", "true", false},
		{"stringList", []any{"a"}, true},
		{"stringList", []string{"a"}, true},
		{"stringList", "a", false},
		{"objectList", []any{}, true},
		{"objectList", []any{map[string]any{"name": "example.test", "stub_addr": []any{"192.0.2.1"}}}, true},
		{"objectList", []map[string]any{{"name": "example.test"}}, true},
		{"objectList", []any{"example.test"}, false},
		{"objectList", []any{nil}, false},
		{"objectList", map[string]any{"name": "example.test"}, false},
		{"objectList", "[]", false},
		{"objectList", nil, false},
		{"stringOrStringList", "1.1.1.1 port 53 9.9.9.9", true},
		{"stringOrStringList", "", true},
		{"stringOrStringList", nil, true},
		{"stringOrStringList", []string{"1.1.1.1"}, true},
		{"stringOrStringList", []any{"1.1.1.1", "9.9.9.9 port 53"}, true},
		{"stringOrStringList", []any{}, true},
		{"stringOrStringList", []any{float64(1)}, false},
		{"stringOrStringList", []any{nil}, false},
		{"stringOrStringList", true, false},
		{"stringOrStringList", float64(1), false},
		{"stringOrStringList", map[string]any{"address": "1.1.1.1"}, false},
		{"unknown", "a", false},
	}
	for _, tc := range cases {
		if got := ValueMatchesType(tc.typ, tc.value); got != tc.want {
			t.Errorf("ValueMatchesType(%q, %#v) = %v, want %v", tc.typ, tc.value, got, tc.want)
		}
	}
}

func TestObjectListDefaults(t *testing.T) {
	for _, tc := range []struct {
		value any
		valid bool
	}{
		{nil, true}, {[]any{}, true}, {[]any{map[string]any{"name": "example.test"}}, true},
		{[]any{"example.test"}, false}, {"[]", false}, {map[string]any{}, false},
	} {
		err := validateGroupVars([]GroupVar{{Name: "zones", Type: "objectList", Default: tc.value}}, nil)
		if (err == nil) != tc.valid {
			t.Errorf("default %#v: error=%v, want valid=%v", tc.value, err, tc.valid)
		}
	}
}

func TestStringOrStringListDefaults(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  bool
	}{
		{nil, true}, {"", true}, {"1.1.1.1", true},
		{[]string{"1.1.1.1"}, true}, {[]any{"1.1.1.1"}, true},
		{[]any{}, true}, {true, false}, {[]any{53}, false},
	} {
		err := validateGroupVars([]GroupVar{{Name: "forwarders", Type: "stringOrStringList", Default: tc.value}}, nil)
		if (err == nil) != tc.want {
			t.Errorf("default %#v: error=%v, want valid=%v", tc.value, err, tc.want)
		}
	}
}

// NormalizeInteger is the number behind ValueMatchesType("integer"): it must
// accept exactly the values the preflight accepts, so a diagnostic that builds
// a port into a command cannot read a value the preflight would have rejected,
// or reject one it accepts.
func TestNormalizeIntegerAgreesWithValueMatchesType(t *testing.T) {
	huge := "99999999999999999999" // a decimal string: an integer, but not an int64
	values := []any{
		0, 1, 9400, -1, int8(5), int16(9400), int32(9400), int64(9400), uint(9400), uint8(200), uint16(9400), uint32(9400), uint64(9400),
		uint64(math.MaxUint64), uint(math.MaxUint),
		float64(9400), float32(9400), float64(9400.5), float64(1 << 53), float64(1<<53 + 2), math.NaN(), math.Inf(1), math.Inf(-1),
		json.Number("9400"), json.Number("9400.0"), json.Number("abc"), json.Number("9223372036854775808"),
		"9400", "+9400", "-9400", "09400", " 9400", "9400 ", "9400.0", "0x24c8", "", "metrics", "{{ x }}", huge, "-" + huge,
		nil, true, []any{9400}, map[string]any{"a": 1},
	}
	for _, value := range values {
		n, ok := NormalizeInteger(value)
		matches := ValueMatchesType("integer", value)
		if ok && !matches {
			t.Errorf("NormalizeInteger(%#v) = %d but ValueMatchesType rejects it", value, n)
		}
		// The two differ only for integers that do not fit an int64.
		if matches && !ok {
			switch value.(type) {
			case uint, uint64:
			case json.Number:
			case string:
			default:
				t.Errorf("ValueMatchesType accepts %#v but NormalizeInteger does not", value)
			}
		}
	}
	for value, want := range map[any]int64{9400: 9400, "9400": 9400, float64(9400): 9400, json.Number("9400"): 9400, "+9400": 9400, "09400": 9400, int64(-3): -3} {
		if n, ok := NormalizeInteger(value); !ok || n != want {
			t.Errorf("NormalizeInteger(%#v) = %d, %v; want %d", value, n, ok, want)
		}
	}
	for _, value := range []any{9400.5, "9400.0", "", " 9400", huge, uint64(math.MaxUint64), json.Number("9223372036854775808"), nil, true, "{{ x }}"} {
		if n, ok := NormalizeInteger(value); ok {
			t.Errorf("NormalizeInteger(%#v) = %d, want not ok", value, n)
		}
	}
}
