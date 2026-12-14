package main

import (
	"context"
	"encoding/xml"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAuditRole(t *testing.T) {
	const clean = `{"Statement":{"Effect":"Allow","Action":"ec2:DescribeInstances"}}`
	const unsafe = `{"Statement":{"Effect":"Allow","Action":"kms:*"}}`
	arn := examplePolicy().InstanceRole
	for _, tc := range []struct{ name, role, inline, attached, reason string }{
		{"clean", arn, clean, clean, ""},
		{"other account", strings.Replace(arn, "123456789012", strings.Repeat("0", 12), 1), clean, clean, "different instance role"},
		{"inline", arn, unsafe, clean, "IAM Allow"},
		{"attached", arn, clean, unsafe, "IAM Allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := func(_ context.Context, action string, params url.Values, out any) error {
				var result string
				switch action {
				case "GetRole":
					require.Equal(t, "signer", params.Get("RoleName"))
					result = "<Role><Arn>" + tc.role + "</Arn></Role>"
				case "ListRolePolicies":
					result = "<PolicyNames><member>host</member></PolicyNames><IsTruncated>false</IsTruncated>"
				case "GetRolePolicy":
					require.Equal(t, "host", params.Get("PolicyName"))
					result = "<PolicyDocument>" + url.PathEscape(tc.inline) + "</PolicyDocument>"
				case "ListAttachedRolePolicies":
					if params.Get("Marker") == "" {
						result = "<AttachedPolicies/><IsTruncated>true</IsTruncated><Marker>next</Marker>"
					} else {
						require.Equal(t, "next", params.Get("Marker"))
						result = "<AttachedPolicies><member><PolicyArn>managed</PolicyArn></member></AttachedPolicies><IsTruncated>false</IsTruncated>"
					}
				case "GetPolicy":
					require.Equal(t, "managed", params.Get("PolicyArn"))
					result = "<Policy><DefaultVersionId>v2</DefaultVersionId></Policy>"
				case "GetPolicyVersion":
					require.Equal(t, "managed", params.Get("PolicyArn"))
					require.Equal(t, "v2", params.Get("VersionId"))
					result = "<PolicyVersion><Document>" + url.PathEscape(tc.attached) + "</Document></PolicyVersion>"
				default:
					t.Fatalf("unexpected IAM action %s", action)
				}
				return xml.Unmarshal([]byte("<Response><"+action+"Result>"+result+"</"+action+"Result></Response>"), out)
			}
			err := auditRole(t.Context(), query, arn)
			if tc.reason == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.reason)
			}
		})
	}
}
