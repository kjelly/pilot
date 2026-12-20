package contract

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
)

// decimalInteger matches a quoted whole number, such as `port: "2514"`.
var decimalInteger = regexp.MustCompile(`^[+-]?[0-9]+$`)

// ValueMatchesType reports whether a resolved inventory or extra-var value
// fits a groupVar type, in every form the same value reaches Pilot:
// `ansible-inventory --list` JSON decodes every number to float64, a
// YAML-decoded `-e key=2514` is an int, and a quoted `"2514"` in group_vars
// is a string. Ansible renders all three the same way into a template, so
// an integer is accepted as an int, a whole float, a json.Number or a
// decimal string. stringOrStringList preserves scalar, list and explicit-null
// inputs used by FreeIPA forwarders; required-input checks still reject null.
// Other types keep their existing Go forms.
func ValueMatchesType(typ string, value any) bool {
	switch typ {
	case "string", "duration":
		_, ok := value.(string)
		return ok
	case "stringList":
		switch value.(type) {
		case []string, []any:
			return true
		}
		return false
	case "objectList":
		// Components validate nested field names and semantics before mutation.
		switch values := value.(type) {
		case []map[string]any:
			return true
		case []any:
			for _, item := range values {
				if _, ok := item.(map[string]any); !ok {
					return false
				}
			}
			return true
		}
		return false
	case "stringOrStringList":
		switch v := value.(type) {
		case nil, string, []string:
			return true
		case []any:
			for _, item := range v {
				if _, ok := item.(string); !ok {
					return false
				}
			}
			return true
		}
		return false
	case "integer":
		return isInteger(value)
	case "boolean":
		_, ok := value.(bool)
		return ok
	default:
		return false
	}
}

func isInteger(value any) bool {
	_, isInt, _ := integerValue(value)
	return isInt
}

// NormalizeInteger returns the int64 a groupVar of type integer holds, in
// every form ValueMatchesType accepts for it (an int, a whole float from
// `ansible-inventory --list` JSON, a json.Number, a decimal string). It is
// the one place that says which spellings are integers, so a reader that needs
// the number itself (a diagnostic that builds a port into a command) cannot
// disagree with the preflight about what an integer is. ok is false for any
// other value and for an integer that does not fit an int64.
func NormalizeInteger(value any) (n int64, ok bool) {
	n, isInt, inRange := integerValue(value)
	return n, isInt && inRange
}

// integerValue classifies value. isInt is the ValueMatchesType answer; n is
// only meaningful when inRange is also true.
func integerValue(value any) (n int64, isInt, inRange bool) {
	switch v := value.(type) {
	case int:
		return int64(v), true, true
	case int8:
		return int64(v), true, true
	case int16:
		return int64(v), true, true
	case int32:
		return int64(v), true, true
	case int64:
		return v, true, true
	case uint:
		return int64(v), true, uint64(v) <= math.MaxInt64
	case uint8:
		return int64(v), true, true
	case uint16:
		return int64(v), true, true
	case uint32:
		return int64(v), true, true
	case uint64:
		return int64(v), true, v <= math.MaxInt64
	case float64:
		return wholeFloatValue(v)
	case float32:
		return wholeFloatValue(float64(v))
	case json.Number:
		parsed, err := v.Int64()
		return parsed, err == nil, err == nil
	case string:
		if !decimalInteger.MatchString(v) {
			return 0, false, false
		}
		parsed, err := strconv.ParseInt(v, 10, 64)
		// A decimal string is an integer even when it overflows int64.
		return parsed, true, err == nil
	default:
		return 0, false, false
	}
}

func wholeFloatValue(v float64) (n int64, isInt, inRange bool) {
	if !wholeFloat(v) {
		return 0, false, false
	}
	return int64(v), true, true
}

func wholeFloat(v float64) bool {
	return !math.IsInf(v, 0) && !math.IsNaN(v) && v == math.Trunc(v) && math.Abs(v) <= 1<<53
}
