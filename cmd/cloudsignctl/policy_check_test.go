package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/palisadeinc/nitro-cloudsign/v2/internal/keypolicy"
	"github.com/stretchr/testify/require"
)

type recordedKey struct {
	policy string
	grants []types.GrantListEntry
}

func (r recordedKey) DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	return &kms.DescribeKeyOutput{KeyMetadata: &types.KeyMetadata{
		Arn: aws.String(exampleKey), KeySpec: types.KeySpecSymmetricDefault, KeyUsage: types.KeyUsageTypeEncryptDecrypt,
		KeyManager: types.KeyManagerTypeCustomer, KeyState: types.KeyStateEnabled,
	}}, nil
}

func (r recordedKey) GetKeyPolicy(context.Context, *kms.GetKeyPolicyInput, ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	return &kms.GetKeyPolicyOutput{Policy: &r.policy}, nil
}

func (r recordedKey) ListGrants(context.Context, *kms.ListGrantsInput, ...func(*kms.Options)) (*kms.ListGrantsOutput, error) {
	return &kms.ListGrantsOutput{Grants: r.grants}, nil
}

func TestPolicyCommands(t *testing.T) {
	parameters := examplePolicy()
	input, err := json.Marshal(parameters)
	require.NoError(t, err)
	var output bytes.Buffer
	require.NoError(t, dispatch(t.Context(), []string{"policy", "render"}, bytes.NewReader(input), &output))
	good := recordedKey{policy: output.String()}
	document, err := keypolicy.Render(parameters)
	require.NoError(t, err)
	require.JSONEq(t, string(document), good.policy)
	emptyRole := func(context.Context, string) error { return nil }
	require.NoError(t, checkPolicy(t.Context(), exampleKey, parameters, good, emptyRole))

	grant := good
	grant.grants = []types.GrantListEntry{{GrantId: aws.String("example")}}
	require.ErrorContains(t, checkPolicy(t.Context(), exampleKey, parameters, grant, emptyRole), "grant")
	roleError := errors.New("instance role grants KMS")
	require.ErrorIs(t, checkPolicy(t.Context(), exampleKey, parameters, good, func(context.Context, string) error { return roleError }), roleError)

	for name, replacement := range map[string][2]string{
		"root":             {parameters.Administrator, "arn:aws:iam::123456789012:root"},
		"re-encrypt to":    {"\"kms:ReEncrypt*\"", "\"kms:ReEncryptFrom\""},
		"zero certificate": {parameters.Certificates[0], strings.Repeat("0", 96)},
		"network allow":    {"\"purpose\": \"cloudsign-config-blob-key\"", "\"aws:SourceVpce\": \"vpce-EXAMPLE\""},
	} {
		t.Run(name, func(t *testing.T) {
			bad := recordedKey{policy: strings.Replace(good.policy, replacement[0], replacement[1], 1)}
			if name == "network allow" {
				var parsed map[string]any
				require.NoError(t, json.Unmarshal([]byte(good.policy), &parsed))
				for _, element := range parsed["Statement"].([]any) {
					statement := element.(map[string]any)
					if statement["Sid"] == "SealConfig" {
						statement["Condition"].(map[string]any)["StringEquals"].(map[string]any)["aws:SourceVpce"] = "vpce-EXAMPLE"
					}
				}
				changed, err := json.Marshal(parsed)
				require.NoError(t, err)
				bad.policy = string(changed)
			}
			require.NotEqual(t, good.policy, bad.policy)
			require.Error(t, checkPolicy(t.Context(), exampleKey, parameters, bad, emptyRole))
		})
	}
}

func TestIAMRejectsKMSAllows(t *testing.T) {
	for _, statement := range []string{
		`{"Effect":"Allow","Action":"kms:Encrypt","Resource":"*"}`,
		`{"Effect":"Allow","Action":["ssm:UpdateInstanceInformation","kms:ReEncryptTo"],"Resource":"*"}`,
		`{"Effect":"Allow","Action":"*","Resource":"*"}`,
		`{"Effect":"Allow","NotAction":"ec2:*","Resource":"*"}`,
	} {
		require.Error(t, checkIdentityPolicy(`{"Statement":`+statement+`}`))
	}
	require.NoError(t, checkIdentityPolicy(`{"Statement":[{"Effect":"Allow","Action":["ec2:DescribeInstances","ec2:DescribeInstanceTypes"],"Resource":"*"},{"Effect":"Deny","Action":"kms:*","Resource":"*"}]}`))
}
