package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/palisadeinc/nitro-cloudsign/v2/internal/keypolicy"
)

type keyInspector interface {
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetKeyPolicy(context.Context, *kms.GetKeyPolicyInput, ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error)
	ListGrants(context.Context, *kms.ListGrantsInput, ...func(*kms.Options)) (*kms.ListGrantsOutput, error)
}

func checkPolicy(ctx context.Context, keyARN string, in keypolicy.Inputs, client keyInspector, inspectRole func(context.Context, string) error) error {
	expected, err := keypolicy.Render(in)
	if err != nil {
		return err
	}
	key := aws.String(keyARN)
	info, err := client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: key})
	if err != nil {
		return errors.New("cannot describe the KMS key")
	}
	metadata := info.KeyMetadata
	if metadata == nil || aws.ToString(metadata.Arn) != keyARN || aws.ToBool(metadata.MultiRegion) ||
		metadata.KeySpec != types.KeySpecSymmetricDefault || metadata.KeyUsage != types.KeyUsageTypeEncryptDecrypt ||
		metadata.KeyManager != types.KeyManagerTypeCustomer || metadata.KeyState != types.KeyStateEnabled {
		return errors.New("expected the named enabled customer-managed single-Region symmetric encryption key")
	}
	policy, err := client.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: key, PolicyName: aws.String("default")})
	if err != nil || policy.Policy == nil {
		return errors.New("cannot read the default KMS key policy")
	}
	if err := keypolicy.Compare(expected, []byte(*policy.Policy)); err != nil {
		return err
	}
	grants, err := client.ListGrants(ctx, &kms.ListGrantsInput{KeyId: key, Limit: aws.Int32(1)})
	if err != nil {
		return errors.New("cannot list the KMS key's grants")
	}
	if len(grants.Grants) != 0 || grants.Truncated || aws.ToString(grants.NextMarker) != "" {
		return errors.New("the KMS key may have a grant")
	}
	return inspectRole(ctx, in.InstanceRole)
}

func policyCheckCommand(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: cloudsignctl policy check KEY_ARN < policy-inputs.json")
	}
	keyARN := args[0]
	location, err := parseKeyARN(keyARN)
	if err != nil {
		return err
	}
	var in keypolicy.Inputs
	if err := readJSON(input, &in, 32<<10); err != nil {
		return errors.New("policy check requires policy inputs as JSON on stdin")
	}
	rolePrefix := "arn:" + location.partition + ":iam::" + location.account + ":role/"
	if !strings.HasPrefix(in.InstanceRole, rolePrefix) {
		return errors.New("the instance role must belong to the key's account")
	}
	cfg, err := loadAdminConfig(ctx, location.region)
	if err != nil {
		return errors.New("cannot configure administrator AWS credentials")
	}
	if err := checkPolicy(ctx, keyARN, in, kms.NewFromConfig(cfg), iamRoleInspector(cfg, location)); err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, "Key policy matches, no grants found, and no KMS allows found in the instance role's identity policies.")
	return err
}
