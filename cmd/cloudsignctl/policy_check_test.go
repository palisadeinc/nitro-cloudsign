package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/palisadeinc/nitro-cloudsign/v2/internal/keypolicy"
	"github.com/stretchr/testify/require"
)

type recordedKey struct {
	policy        string
	grants        kms.ListGrantsOutput
	metadata      types.KeyMetadata
	ramError      error
	describeError error
}

func (r recordedKey) DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	return &kms.DescribeKeyOutput{KeyMetadata: &r.metadata}, r.describeError
}

func (r recordedKey) GetKeyPolicy(_ context.Context, in *kms.GetKeyPolicyInput, _ ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	switch aws.ToString(in.PolicyName) {
	case "AWS_RAM":
		return &kms.GetKeyPolicyOutput{Policy: aws.String("{}")}, r.ramError
	case "default":
		return &kms.GetKeyPolicyOutput{Policy: &r.policy}, nil
	default:
		return nil, errors.New("unexpected policy name")
	}
}

func (r recordedKey) ListGrants(context.Context, *kms.ListGrantsInput, ...func(*kms.Options)) (*kms.ListGrantsOutput, error) {
	return &r.grants, nil
}

type readDenied struct{}

func (readDenied) ErrorCode() string { return "AccessDeniedException" }
func (readDenied) Error() string     { return "access denied" }

const sharedPrincipalWarning = "Warning: the key administrator and provisioner are the same principal. Sealing and key administration are not separately attributable or revocable.\n"

func TestPolicyCommands(t *testing.T) {
	parameters := examplePolicy()
	input, err := json.Marshal(parameters)
	require.NoError(t, err)
	var output, status bytes.Buffer
	require.NoError(t, dispatch(t.Context(), []string{"policy", "render"}, bytes.NewReader(input), &output, &status, lookupDeviceEvents))
	require.Empty(t, status.String())
	good := recordedKey{policy: output.String(), ramError: &types.NotFoundException{}, metadata: types.KeyMetadata{
		Arn: aws.String(exampleKey), KeySpec: types.KeySpecSymmetricDefault, KeyUsage: types.KeyUsageTypeEncryptDecrypt, MultiRegion: aws.Bool(false),
		KeyManager: types.KeyManagerTypeCustomer, KeyState: types.KeyStateEnabled, Origin: types.OriginTypeAwsKms,
	}}
	document, err := keypolicy.Render(parameters)
	require.NoError(t, err)
	require.JSONEq(t, string(document), good.policy)
	emptyRole := func(context.Context, string) error { return nil }
	require.NoError(t, checkPolicy(t.Context(), exampleKey, parameters, &status, good, emptyRole))
	require.Empty(t, status.String())

	t.Run("shared administrator and provisioner", func(t *testing.T) {
		shared := parameters
		shared.Provisioner = shared.Administrator
		input, err := json.Marshal(shared)
		require.NoError(t, err)
		var output, status bytes.Buffer
		require.NoError(t, dispatch(t.Context(), []string{"policy", "render"}, bytes.NewReader(input), &output, &status, lookupDeviceEvents))
		require.Equal(t, sharedPrincipalWarning, status.String())
		combined := good
		combined.policy = strings.ReplaceAll(good.policy, parameters.Provisioner, shared.Administrator)
		require.NotEqual(t, good.policy, combined.policy)
		require.Equal(t, combined.policy, output.String())

		status.Reset()
		require.NoError(t, checkPolicy(t.Context(), exampleKey, shared, &status, combined, emptyRole))
		require.Equal(t, sharedPrincipalWarning, status.String())
		require.ErrorContains(t, checkPolicy(t.Context(), exampleKey, shared, io.Discard, good, emptyRole), "required statement")

		combined.policy = strings.Replace(combined.policy, "kms:Encrypt", "kms:Decrypt", 1)
		require.ErrorContains(t, checkPolicy(t.Context(), exampleKey, shared, io.Discard, combined, emptyRole), "required statement")

		shared.Provisioner = strings.Replace(shared.Administrator, "administrator", "Administrator", 1)
		status.Reset()
		_, err = renderWithWarning(shared, &status)
		require.NoError(t, err)
		require.Equal(t, sharedPrincipalWarning, status.String())
	})

	t.Run("instance role shared by all three", func(t *testing.T) {
		shared := parameters
		shared.Administrator, shared.Provisioner = shared.InstanceRole, shared.InstanceRole
		input, err := json.Marshal(shared)
		require.NoError(t, err)
		var output, status bytes.Buffer
		err = dispatch(t.Context(), []string{"policy", "render"}, bytes.NewReader(input), &output, &status, lookupDeviceEvents)
		require.EqualError(t, err, "the instance role must differ from both the key administrator and provisioner")
		require.Empty(t, output.String())
		require.Empty(t, status.String())
	})

	for name, mutate := range map[string]func(*types.KeyMetadata){
		"wrong ARN":      func(m *types.KeyMetadata) { m.Arn = aws.String(exampleKey[:len(exampleKey)-1] + "9") },
		"multi-Region":   func(m *types.KeyMetadata) { m.MultiRegion = aws.Bool(true) },
		"disabled":       func(m *types.KeyMetadata) { m.KeyState = types.KeyStateDisabled },
		"asymmetric":     func(m *types.KeyMetadata) { m.KeySpec = "RSA_2048" },
		"usage":          func(m *types.KeyMetadata) { m.KeyUsage = "SIGN_VERIFY" },
		"manager":        func(m *types.KeyMetadata) { m.KeyManager = "AWS" },
		"imported":       func(m *types.KeyMetadata) { m.Origin = "EXTERNAL" },
		"CloudHSM":       func(m *types.KeyMetadata) { m.Origin = "AWS_CLOUDHSM" },
		"external store": func(m *types.KeyMetadata) { m.Origin = "EXTERNAL_KEY_STORE" },
		"missing origin": func(m *types.KeyMetadata) { m.Origin = "" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			mutate(&bad.metadata)
			require.ErrorContains(t, checkPolicy(t.Context(), exampleKey, parameters, io.Discard, bad, emptyRole), "expected the named")
		})
	}
	for _, tc := range []struct {
		name, reason string
		change       func(*recordedKey)
	}{
		{"grant", "grant", func(k *recordedKey) { k.grants.Grants = []types.GrantListEntry{{GrantId: aws.String("example")}} }},
		{"truncated", "grant", func(k *recordedKey) { k.grants.Truncated = true }},
		{"marker", "grant", func(k *recordedKey) { k.grants.NextMarker = aws.String("next") }},
		{"shared", "AWS_RAM", func(k *recordedKey) { k.ramError = nil }},
		{"unknown sharing", "cannot rule out", func(k *recordedKey) { k.ramError = errors.New("unavailable") }},
		{"denied", "only the key administrator", func(k *recordedKey) { k.describeError = readDenied{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			tc.change(&bad)
			require.ErrorContains(t, checkPolicy(t.Context(), exampleKey, parameters, io.Discard, bad, emptyRole), tc.reason)
		})
	}
	roleError := errors.New("instance role grants KMS")
	require.ErrorIs(t, checkPolicy(t.Context(), exampleKey, parameters, io.Discard, good, func(context.Context, string) error { return roleError }), roleError)

	for name, replacement := range map[string][2]string{
		"root":             {parameters.Administrator, "arn:aws:iam::123456789012:root"},
		"re-encrypt to":    {"\"kms:ReEncrypt*\"", "\"kms:ReEncryptFrom\""},
		"zero certificate": {parameters.Certificates[0], strings.Repeat("0", 96)},
		"network allow":    {"\"purpose\": \"cloudsign-config-blob-key\"", "\"aws:SourceVpce\": \"vpce-EXAMPLE\""},
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			bad.policy = strings.Replace(good.policy, replacement[0], replacement[1], 1)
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
			require.Error(t, checkPolicy(t.Context(), exampleKey, parameters, io.Discard, bad, emptyRole))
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

func TestPolicyCheckWarningStream(t *testing.T) {
	t.Setenv("AWS_CONFIG_FILE", os.DevNull)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", os.DevNull)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_DEFAULT_PROFILE", "")
	shared := examplePolicy()
	shared.Provisioner = shared.Administrator
	input, err := json.Marshal(shared)
	require.NoError(t, err)

	// Stop at the warning write, before any key lookup, whichever stream is used.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reader, writer := io.Pipe()
	require.NoError(t, reader.Close())
	var output, status bytes.Buffer
	err = dispatch(ctx, []string{"policy", "check", exampleKey}, bytes.NewReader(input),
		io.MultiWriter(&output, writer), io.MultiWriter(&status, writer), lookupDeviceEvents)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Empty(t, output.String())
	require.Equal(t, sharedPrincipalWarning, status.String())
}

func TestPolicyCheckArguments(t *testing.T) {
	for _, tc := range []struct {
		args          []string
		input, reason string
	}{
		{nil, "", "usage:"},
		{[]string{exampleKey, "extra"}, "", "usage:"},
		{[]string{"invalid"}, "", "key ARN"},
		{[]string{exampleKey}, "bad", "JSON"},
		{[]string{exampleKey}, `{"instance_role":"arn:aws-cn:iam::123456789012:role/signer"}`, "key's account"},
	} {
		var out bytes.Buffer
		err := dispatch(t.Context(), append([]string{"policy", "check"}, tc.args...), strings.NewReader(tc.input), &out, io.Discard, lookupDeviceEvents)
		require.ErrorContains(t, err, tc.reason)
		require.Empty(t, out.String())
	}
}
