package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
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

func (location keyLocation) checkRole(arn string) error {
	prefix := "arn:" + location.partition + ":iam::" + location.account + ":role/"
	if !strings.HasPrefix(arn, prefix) {
		return errors.New("the instance role must belong to the key's account")
	}
	return nil
}

func loadAdminConfig(ctx context.Context, region string) (aws.Config, error) {
	return awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region),
		awsconfig.WithEC2IMDSClientEnableState(imds.ClientDisabled),
		awsconfig.WithHTTPClient(awshttp.NewBuildableClient()))
}

// signedAWS sends the few read-only IAM, EC2 and CloudTrail operations used here
// using the existing SDK transport and credentials.
func signedAWS(ctx context.Context, cfg aws.Config, service, region, endpoint, contentType, target string, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		data, status, err := sendAWS(ctx, cfg, service, region, endpoint, contentType, target, body)
		if err != nil {
			return nil, err
		}
		if status == http.StatusOK {
			return data, nil
		}
		code := awsErrorCode(data)
		retry := status == http.StatusTooManyRequests || status >= 500 || strings.HasPrefix(code, "Throttl") || code == "RequestLimitExceeded"
		if !retry || attempt >= 2 {
			return nil, fmt.Errorf("%s refused the request (HTTP %d, %s)", service, status, code)
		}
		select {
		case <-time.After(time.Second << attempt):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Return only the service code. Messages can contain request details.
func awsErrorCode(data []byte) string {
	var problem struct {
		Type string `json:"__type"`
		Code string `json:"code"`
		IAM  string `xml:"Error>Code"`
		EC2  string `xml:"Errors>Error>Code"`
	}
	if json.Unmarshal(data, &problem) != nil && xml.Unmarshal(data, &problem) != nil {
		return "unknown error"
	}
	for _, code := range []string{problem.Type, problem.Code, problem.IAM, problem.EC2} {
		if code != "" {
			return code[strings.LastIndexByte(code, '#')+1:]
		}
	}
	return "unknown error"
}

func sendAWS(ctx context.Context, cfg aws.Config, service, region, endpoint, contentType, target string, body []byte) ([]byte, int, error) {
	credentials, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, 0, errors.New("cannot load AWS credentials")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", contentType)
	if target != "" {
		req.Header.Set("X-Amz-Target", target)
	}
	sum := sha256.Sum256(body)
	if err := v4.NewSigner().SignHTTP(ctx, credentials, req, hex.EncodeToString(sum[:]), service, region, time.Now()); err != nil {
		return nil, 0, errors.New("cannot sign AWS request")
	}
	response, err := cfg.HTTPClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, fmt.Errorf("cannot reach %s", service)
	}
	defer func() { _ = response.Body.Close() }()
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil && ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}
	if err != nil || len(data) > limit {
		return nil, 0, fmt.Errorf("cannot read %s response", service)
	}
	return data, response.StatusCode, nil
}
