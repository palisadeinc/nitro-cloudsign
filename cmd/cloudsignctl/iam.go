package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
)

type iamQuery func(context.Context, string, url.Values, any) error

func iamRoleInspector(cfg aws.Config, location keyLocation) func(context.Context, string) error {
	endpoint, region := "iam.amazonaws.com", "us-east-1"
	switch location.partition {
	case "aws-cn":
		endpoint, region = "iam.cn-north-1.amazonaws.com.cn", "cn-north-1"
	case "aws-us-gov":
		endpoint, region = "iam.us-gov.amazonaws.com", "us-gov-west-1"
	}
	query := func(ctx context.Context, action string, params url.Values, output any) error {
		params.Set("Action", action)
		params.Set("Version", "2010-05-08")
		data, err := signedAWS(ctx, cfg, "iam", region, endpoint, "application/x-www-form-urlencoded", "", []byte(params.Encode()))
		if err != nil {
			return fmt.Errorf("%s: %w", action, err)
		}
		if err := xml.Unmarshal(data, output); err != nil {
			return fmt.Errorf("cannot decode IAM %s response", action)
		}
		return nil
	}
	return func(ctx context.Context, arn string) error { return auditRole(ctx, query, arn) }
}

func auditRole(ctx context.Context, query iamQuery, arn string) error {
	_, name, _ := strings.Cut(arn, ":role/")
	roleName := path.Base(name)
	var role struct {
		ARN string `xml:"GetRoleResult>Role>Arn"`
	}
	if err := query(ctx, "GetRole", url.Values{"RoleName": {roleName}}, &role); err != nil {
		return err
	}
	if role.ARN != arn {
		return errors.New("IAM returned a different instance role. Use credentials in the key's account")
	}
	for _, action := range []string{"ListRolePolicies", "ListAttachedRolePolicies"} {
		if err := auditListedRolePolicies(ctx, query, roleName, action); err != nil {
			return err
		}
	}
	return nil
}

type listedPolicies struct {
	Inline    []string `xml:"PolicyNames>member"`
	Attached  []string `xml:"AttachedPolicies>member>PolicyArn"`
	Truncated bool     `xml:"IsTruncated"`
	Marker    string
}

func auditListedRolePolicies(ctx context.Context, query iamQuery, roleName, action string) error {
	params := url.Values{"RoleName": {roleName}}
	seen := map[string]bool{}
	for {
		var response struct {
			Inline   *listedPolicies `xml:"ListRolePoliciesResult"`
			Attached *listedPolicies `xml:"ListAttachedRolePoliciesResult"`
		}
		if err := query(ctx, action, params, &response); err != nil {
			return err
		}
		list := response.Inline
		if action == "ListAttachedRolePolicies" {
			list = response.Attached
		}
		if list == nil {
			return errors.New("IAM did not return the instance role's policy list")
		}
		for _, name := range list.Inline {
			var output struct {
				Document string `xml:"GetRolePolicyResult>PolicyDocument"`
			}
			if err := query(ctx, "GetRolePolicy", url.Values{"RoleName": {roleName}, "PolicyName": {name}}, &output); err != nil {
				return err
			}
			if err := checkIdentityPolicy(output.Document); err != nil {
				return err
			}
		}
		for _, arn := range list.Attached {
			if err := auditAttachedPolicy(ctx, query, arn); err != nil {
				return err
			}
		}
		if !list.Truncated {
			return nil
		}
		if list.Marker == "" || seen[list.Marker] {
			return errors.New("invalid IAM pagination marker")
		}
		seen[list.Marker] = true
		params.Set("Marker", list.Marker)
	}
}

func auditAttachedPolicy(ctx context.Context, query iamQuery, arn string) error {
	var policy struct {
		Version string `xml:"GetPolicyResult>Policy>DefaultVersionId"`
	}
	if err := query(ctx, "GetPolicy", url.Values{"PolicyArn": {arn}}, &policy); err != nil {
		return err
	}
	if policy.Version == "" {
		return errors.New("IAM did not return the default managed policy version")
	}
	var version struct {
		Document string `xml:"GetPolicyVersionResult>PolicyVersion>Document"`
	}
	if err := query(ctx, "GetPolicyVersion", url.Values{"PolicyArn": {arn}, "VersionId": {policy.Version}}, &version); err != nil {
		return err
	}
	return checkIdentityPolicy(version.Document)
}

type actionNames []string

func (names *actionNames) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*names = actionNames{single}
		return nil
	}
	type actionList []string
	var list actionList
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	*names = actionNames(list)
	return nil
}

type identityStatement struct {
	Effect    string
	Action    actionNames
	NotAction actionNames
}

func checkIdentityPolicy(encoded string) error {
	document := encoded
	if !strings.HasPrefix(strings.TrimSpace(document), "{") {
		var err error
		document, err = url.PathUnescape(encoded)
		if err != nil {
			return errors.New("cannot decode IAM policy document")
		}
	}
	var policy struct{ Statement json.RawMessage }
	if err := json.Unmarshal([]byte(document), &policy); err != nil || len(policy.Statement) == 0 {
		return errors.New("invalid IAM policy document")
	}
	var statements []identityStatement
	if policy.Statement[0] == '{' {
		statements = make([]identityStatement, 1)
		if err := json.Unmarshal(policy.Statement, &statements[0]); err != nil {
			return errors.New("invalid IAM policy statement")
		}
	} else if err := json.Unmarshal(policy.Statement, &statements); err != nil || len(statements) == 0 {
		return errors.New("invalid IAM policy statements")
	}
	for _, statement := range statements {
		if statement.Effect == "Deny" {
			continue
		}
		if statement.Effect != "Allow" {
			return errors.New("invalid IAM policy statement effect")
		}
		if len(statement.NotAction) != 0 && !excludesKMS(statement.NotAction) {
			return errors.New("the instance role has an IAM Allow with NotAction that can include KMS")
		}
		for _, action := range statement.Action {
			service, _, _ := strings.Cut(strings.ToLower(action), ":")
			match, err := path.Match(service, "kms")
			if match || err != nil {
				return errors.New("the instance role has an IAM Allow that can include KMS")
			}
		}
	}
	return nil
}

func excludesKMS(names actionNames) bool {
	for _, name := range names {
		if name == "*" || strings.EqualFold(name, "kms:*") {
			return true
		}
	}
	return false
}
