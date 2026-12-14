package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
)

var signerKeyARN = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):kms:([a-z0-9]+(?:-[a-z0-9]+)+):([0-9]{12}):key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type keyLocation struct {
	partition, region, account string
}

func parseKeyARN(value string) (keyLocation, error) {
	m := signerKeyARN.FindStringSubmatch(value)
	if len(m) != 4 || (m[1] == "aws-cn") != strings.HasPrefix(m[2], "cn-") ||
		(m[1] == "aws-us-gov") != strings.HasPrefix(m[2], "us-gov-") {
		return keyLocation{}, errors.New("use a full single-Region KMS key ARN from the provisioning record")
	}
	return keyLocation{partition: m[1], region: m[2], account: m[3]}, nil
}

func loadAdminConfig(ctx context.Context, region string) (aws.Config, error) {
	return awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region),
		awsconfig.WithEC2IMDSClientEnableState(imds.ClientDisabled),
		awsconfig.WithHTTPClient(awshttp.NewBuildableClient()))
}

// signedAWS sends the few read-only IAM and CloudTrail operations used here
// using the existing SDK transport and credentials.
func signedAWS(ctx context.Context, cfg aws.Config, service, region, endpoint, contentType, target string, body []byte) ([]byte, error) {
	credentials, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, errors.New("cannot load administrator AWS credentials")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if target != "" {
		req.Header.Set("X-Amz-Target", target)
	}
	sum := sha256.Sum256(body)
	if err := v4.NewSigner().SignHTTP(ctx, credentials, req, hex.EncodeToString(sum[:]), service, region, time.Now()); err != nil {
		return nil, errors.New("cannot sign administrator AWS request")
	}
	response, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s", service)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s refused the request (HTTP %d)", service, response.StatusCode)
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(data) > limit {
		return nil, fmt.Errorf("cannot read %s response", service)
	}
	return data, nil
}
