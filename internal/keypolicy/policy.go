// Package keypolicy renders the policy shared by cloudsignctl and Terraform.
package keypolicy

import (
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

//go:embed policy.json.tftpl
var template string

var (
	adminRole             = regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@-]+(/[a-zA-Z0-9_+=,.@-]+)*$`)
	provisioningPrincipal = regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):iam::[0-9]{12}:(role|user)/[a-zA-Z0-9_+=,.@-]+(/[a-zA-Z0-9_+=,.@-]+)*$`)
)

// Inputs are the approved principals and enclave measurements for one signer.
type Inputs struct {
	Administrator string   `json:"administrator"`
	Provisioner   string   `json:"provisioner"`
	InstanceRole  string   `json:"instance_role"`
	Certificates  []string `json:"certificates"`
	Strict        []string `json:"strict_measurements,omitempty"`
}

// ValidMeasurement reports whether a measurement is a nonzero SHA-384 digest.
func ValidMeasurement(value string) bool {
	if len(value) != hex.EncodedLen(sha512.Size384) || strings.Trim(value, "0") == "" {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// RoleMeasurement computes Nitro's PCR3 for an IAM role ARN.
func RoleMeasurement(role string) string {
	digest := sha512.Sum384(append(make([]byte, sha512.Size384), role...))
	return hex.EncodeToString(digest[:])
}

// Render validates the inputs and substitutes them into the shared template.
func Render(in Inputs) ([]byte, error) {
	if !adminRole.MatchString(in.Administrator) || !adminRole.MatchString(in.InstanceRole) || !provisioningPrincipal.MatchString(in.Provisioner) {
		return nil, errors.New("policy requires IAM role ARNs for administrator and instance role and an IAM role or user ARN for provisioner")
	}
	if strings.EqualFold(in.Administrator, in.InstanceRole) || strings.EqualFold(in.Administrator, in.Provisioner) || strings.EqualFold(in.InstanceRole, in.Provisioner) {
		return nil, errors.New("policy requires three distinct principals")
	}
	if len(in.Certificates) == 0 {
		return nil, errors.New("policy requires at least one PCR8 certificate measurement")
	}
	certificates := make([]string, len(in.Certificates))
	for i, certificate := range in.Certificates {
		if !ValidMeasurement(certificate) {
			return nil, errors.New("invalid or zero PCR8 certificate measurement")
		}
		certificates[i] = strings.ToLower(certificate)
	}
	certificateJSON, err := json.Marshal(certificates)
	if err != nil {
		return nil, err
	}

	before, remainder, found := strings.Cut(template, "%{ if strict_mode }")
	if !found {
		return nil, errors.New("policy template is missing its strict mode block")
	}
	strict, after, found := strings.Cut(remainder, "%{ endif }")
	if !found {
		return nil, errors.New("policy template is missing the end of its strict mode block")
	}
	var exact [3]string
	if in.Strict == nil {
		strict = ""
	} else {
		if len(in.Strict) != len(exact) {
			return nil, errors.New("strict mode requires exactly PCR0, PCR1 and PCR2")
		}
		for i, measurement := range in.Strict {
			if !ValidMeasurement(measurement) {
				return nil, errors.New("strict mode requires valid nonzero PCR0, PCR1 and PCR2 measurements")
			}
			exact[i] = strings.ToLower(measurement)
		}
	}
	rendered := strings.NewReplacer(
		"${administrator}", in.Administrator,
		"${provisioner}", in.Provisioner,
		"${instance_role}", in.InstanceRole,
		"${certificates}", string(certificateJSON),
		"${pcr3}", RoleMeasurement(in.InstanceRole),
		"${pcr0}", exact[0],
		"${pcr1}", exact[1],
		"${pcr2}", exact[2],
	).Replace(before + strict + after)
	if !json.Valid([]byte(rendered)) || strings.Contains(rendered, "${") {
		return nil, errors.New("invalid rendered policy template")
	}
	return []byte(rendered), nil
}
