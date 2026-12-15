package keypolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

type document struct {
	Version   string            `json:"Version"`
	Statement []json.RawMessage `json:"Statement"`
}

// Compare requires the statements in the rendered policy, accounting for the
// equivalent scalar, array, and wildcard representations KMS returns.
func Compare(expected, actual []byte) error {
	want, err := normalize(expected)
	if err != nil {
		return err
	}
	got, err := normalize(actual)
	if err != nil {
		return err
	}
	for _, statement := range want {
		if !slices.Contains(got, statement) {
			return errors.New("live key policy is missing or changes a required statement")
		}
	}
	if len(want) != len(got) {
		return errors.New("live key policy contains additional statements")
	}
	return nil
}

func normalize(source []byte) ([]string, error) {
	var doc document
	if err := json.Unmarshal(source, &doc); err != nil || doc.Version != "2012-10-17" || len(doc.Statement) == 0 {
		return nil, errors.New("invalid key policy document")
	}
	out := make([]string, 0, len(doc.Statement))
	for _, raw := range doc.Statement {
		var statement map[string]any
		if err := json.Unmarshal(raw, &statement); err != nil || statement == nil {
			return nil, errors.New("invalid key policy statement")
		}
		delete(statement, "Sid")
		if principal, exists := statement["Principal"]; exists {
			if value, ok := principal.(string); ok && value == "*" {
				statement["Principal"] = map[string]any{"AWS": "*"}
			}
		}
		for field, value := range statement {
			statement[field] = normalizeValue(value, field == "Action")
		}
		encoded, err := json.Marshal(statement)
		if err != nil {
			return nil, fmt.Errorf("normalize key policy: %w", err)
		}
		out = append(out, string(encoded))
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func normalizeValue(value any, lower bool) any {
	switch value := value.(type) {
	case string:
		if lower {
			return strings.ToLower(value)
		}
	case []any:
		values := make([]string, 0, len(value))
		for _, item := range value {
			text, ok := item.(string)
			if !ok {
				return value
			}
			values = append(values, normalizeValue(text, lower).(string))
		}
		slices.Sort(values)
		values = slices.Compact(values)
		if len(values) == 1 {
			return values[0]
		}
		return values
	case map[string]any:
		for key, item := range value {
			value[key] = normalizeValue(item, lower || strings.HasSuffix(key, "IgnoreCase"))
		}
	}
	return value
}
