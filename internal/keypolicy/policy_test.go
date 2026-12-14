package keypolicy

import (
	"encoding/json"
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

func TestRenderRequiredStatements(t *testing.T) {
	for _, strict := range []bool{false, true} {
		for _, overlap := range []bool{false, true} {
			in := example()
			if overlap {
				in.Certificates = append(in.Certificates, strings.Repeat("cd", 48))
			}
			if strict {
				in.Strict = []string{strings.Repeat("01", 48), strings.Repeat("02", 48), strings.Repeat("03", 48)}
			}
			data, err := Render(in)
			require.NoError(t, err)
			require.NotContains(t, string(data), ":root")
			require.NotContains(t, string(data), strings.Repeat("0", 96))
			for _, network := range []string{"SourceIp", "SourceVpc", "SourceVpce", "VpcSourceIp", "ViaAWSService"} {
				require.NotContains(t, string(data), network)
			}
			var doc struct {
				Statement []map[string]any
			}
			require.NoError(t, json.Unmarshal(data, &doc))
			statements := map[string]map[string]any{}
			for _, stmt := range doc.Statement {
				sid := stmt["Sid"].(string)
				require.NotContains(t, statements, sid)
				statements[sid] = stmt
			}
			for name, action := range map[string]string{
				"SealConfig": "kms:Encrypt", "OpenConfigOrStore": "kms:Decrypt",
				"CreateStoreKey": "kms:GenerateDataKey", "AnnounceDevice": "kms:GenerateDataKey",
			} {
				require.Equal(t, "Allow", statements[name]["Effect"])
				require.Equal(t, action, statements[name]["Action"])
			}
			require.Equal(t, map[string]any{"AWS": in.Administrator}, statements["AdministerKey"]["Principal"])
			require.Equal(t, map[string]any{"AWS": in.Provisioner}, statements["SealConfig"]["Principal"])
			require.Equal(t, map[string]any{"AWS": in.InstanceRole}, statements["AnnounceDevice"]["Principal"])
			for name, conditions := range map[string]map[string]any{
				"RequireApprovedCertificate":     {"kms:RecipientAttestation:PCR8": in.Certificates},
				"RequireInstanceRoleMeasurement": {"kms:RecipientAttestation:PCR3": RoleMeasurement(in.InstanceRole)},
			} {
				want, err := json.Marshal(map[string]any{"StringNotEqualsIgnoreCase": conditions})
				require.NoError(t, err)
				got, err := json.Marshal(statements[name]["Condition"])
				require.NoError(t, err)
				require.JSONEq(t, string(want), string(got))
			}
			for _, name := range []string{"RequirePCR0", "RequirePCR1", "RequirePCR2"} {
				_, exists := statements[name]
				require.Equal(t, strict, exists, name)
				if strict {
					require.Len(t, statements[name]["Condition"].(map[string]any)["StringNotEqualsIgnoreCase"], 1)
				}
			}
			require.ElementsMatch(t, []any{"kms:CreateGrant", "kms:ReEncrypt*", "kms:GenerateDataKeyWithoutPlaintext", "kms:GenerateDataKeyPair*"},
				statements["NoGrantsOrAlternateCryptography"]["Action"])
			for _, name := range []string{"EncryptOnlyForConfig", "EncryptWithNoExtraContextKeys", "OnlyProvisionerMayEncrypt", "OnlyInstanceMayUseAttestedOperations", "DecryptOnlyConfigOrStore", "GenerateOnlyStoreOrFingerprint", "FingerprintMustBePresent", "FingerprintWithNoExtraContextKeys", "NoInstanceAdministration"} {
				require.Equal(t, "Deny", statements[name]["Effect"], name)
				require.Equal(t, "*", statements[name]["Principal"], name)
				require.NotEmpty(t, statements[name]["Condition"], name)
			}
		}
	}
}

func TestRenderRefusesInvalidInputs(t *testing.T) {
	for name, mutate := range map[string]func(*Inputs){
		"empty":        func(in *Inputs) { in.Certificates = nil },
		"all zero":     func(in *Inputs) { in.Certificates = append(in.Certificates, strings.Repeat("0", 96)) },
		"non-hex":      func(in *Inputs) { in.Certificates[0] = strings.Repeat("z", 96) },
		"short digest": func(in *Inputs) { in.Certificates[0] = "ab" },
		"root":         func(in *Inputs) { in.Administrator = "arn:aws:iam::123456789012:root" },
		"shared role":  func(in *Inputs) { in.InstanceRole = in.Provisioner },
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
