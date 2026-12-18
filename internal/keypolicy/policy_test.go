package keypolicy

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func example() Inputs {
	return Inputs{
		Administrator: "arn:aws:iam::123456789012:role/administrator",
		Provisioner:   "arn:aws:iam::123456789012:role/provisioner",
		InstanceRole:  "arn:aws:iam::123456789012:role/signer",
		Certificates:  []string{strings.Repeat("ab", 48)},
	}
}

// The reference policy contains all three strict pins and two certificates.
// Derive the other three cases by removing only the optional restrictions
// or the second certificate. Compare the entire document, including denies.
func TestRenderRequiredStatements(t *testing.T) {
	golden, err := os.ReadFile("testdata/strict-policy.json")
	require.NoError(t, err)
	for _, tc := range []struct {
		name            string
		strict, overlap bool
	}{
		{"default", false, false},
		{"overlap", false, true},
		{"strict", true, false},
		{"strict overlap", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := example()
			var want struct {
				Version   string
				Statement []map[string]any
			}
			require.NoError(t, json.Unmarshal(golden, &want))
			if tc.strict {
				in.Strict = []string{strings.Repeat("01", 48), strings.Repeat("02", 48), strings.Repeat("03", 48)}
			} else {
				want.Statement = slices.DeleteFunc(want.Statement, func(stmt map[string]any) bool {
					return strings.HasPrefix(stmt["Sid"].(string), "RequirePCR")
				})
			}
			if tc.overlap {
				in.Certificates = append(in.Certificates, strings.Repeat("cd", 48))
			} else {
				for _, stmt := range want.Statement {
					if stmt["Sid"] == "RequireApprovedCertificate" {
						stmt["Condition"] = map[string]any{
							"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR8": in.Certificates},
						}
					}
				}
			}
			expected, err := json.Marshal(want)
			require.NoError(t, err)
			data, err := Render(in)
			require.NoError(t, err)
			require.JSONEq(t, string(expected), string(data))
			require.NotContains(t, string(data), ":root")
			require.NotContains(t, string(data), strings.Repeat("0", 96))
			for _, network := range []string{"SourceIp", "SourceVpc", "SourceVpce", "VpcSourceIp", "ViaAWSService"} {
				require.NotContains(t, string(data), network)
			}
		})
	}
}

func TestRenderSharedAdministrator(t *testing.T) {
	in := example()
	in.Provisioner = in.Administrator
	rendered, err := Render(in)
	require.NoError(t, err)
	require.True(t, json.Valid(rendered))
}

func TestRenderRefusesSharedInstanceRole(t *testing.T) {
	in := example()
	for _, role := range []string{
		in.Administrator, strings.Replace(in.Administrator, "administrator", "Administrator", 1),
		in.Provisioner, strings.Replace(in.Provisioner, "provisioner", "Provisioner", 1),
	} {
		in.InstanceRole = role
		rendered, err := Render(in)
		require.EqualError(t, err, "the instance role must differ from both the key administrator and provisioner")
		require.Empty(t, rendered)
	}
}

func TestRenderRefusesInvalidInputs(t *testing.T) {
	for name, mutate := range map[string]func(*Inputs){
		"empty":        func(in *Inputs) { in.Certificates = nil },
		"all zero":     func(in *Inputs) { in.Certificates = append(in.Certificates, strings.Repeat("0", 96)) },
		"non-hex":      func(in *Inputs) { in.Certificates[0] = strings.Repeat("z", 96) },
		"short digest": func(in *Inputs) { in.Certificates[0] = "ab" },
		"root":         func(in *Inputs) { in.Administrator = "arn:aws:iam::123456789012:root" },
		"strict empty": func(in *Inputs) { in.Strict = []string{} },
		"strict extra": func(in *Inputs) { in.Strict = []string{"x", "x", "x", "x"} },
		"strict zero": func(in *Inputs) {
			in.Strict = []string{in.Certificates[0], in.Certificates[0], strings.Repeat("0", 96)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := example()
			mutate(&in)
			rendered, err := Render(in)
			require.Error(t, err)
			require.Empty(t, rendered)
		})
	}
}

func TestCompareRecordedPolicyShape(t *testing.T) {
	in := example()
	in.Certificates = append(in.Certificates, strings.Repeat("CD", 48))
	rendered, err := Render(in)
	require.NoError(t, err)
	var live struct {
		Version   string
		Statement []map[string]any
	}
	require.NoError(t, json.Unmarshal(rendered, &live))
	slices.Reverse(live.Statement)
	for _, statement := range live.Statement {
		if principal, ok := statement["Principal"].(string); ok {
			statement["Principal"] = map[string]any{"AWS": []string{principal}}
		}
		if single, ok := statement["Action"].(string); ok {
			statement["Action"] = []string{strings.ToLower(single)}
		} else {
			slices.Reverse(statement["Action"].([]any))
		}
	}
	actual, err := json.Marshal(live)
	require.NoError(t, err)
	require.NoError(t, Compare(rendered, actual))
	for _, mutation := range []struct{ old, replacement string }{
		{in.Administrator, "arn:aws:iam::123456789012:root"},
		{"kms:ReEncrypt*", "kms:ReEncryptFrom"},
		{in.Certificates[0], strings.Repeat("0", 96)},
		{"kms:EncryptionContext:purpose", "aws:SourceVpce"},
	} {
		changed := strings.Replace(string(actual), mutation.old, mutation.replacement, 1)
		require.NotEqual(t, string(actual), changed)
		require.Error(t, Compare(rendered, []byte(changed)))
	}
}
