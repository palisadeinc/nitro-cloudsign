package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/stretchr/testify/require"
)

type fakeHTTP func(*http.Request) *http.Response

func (f fakeHTTP) Do(req *http.Request) (*http.Response, error) { return f(req), nil }

func TestLookupTrail(t *testing.T) {
	location, err := parseKeyARN(exampleKey)
	require.NoError(t, err)
	check := deviceCheck{location: location, instance: "host", start: time.Unix(10, 0), end: time.Unix(15, 0)}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		reason string
	}{
		{"throttle", 400, `{"__type":"service#ThrottlingException"}`, ""},
		{"unavailable", 503, "temporarily unavailable", ""},
		{"denied", 403, `{"__type":"AccessDeniedException","message":"private"}`, "AccessDeniedException"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			cfg := aws.Config{Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")}
			cfg.HTTPClient = fakeHTTP(func(req *http.Request) *http.Response {
				calls++
				var lookup trailLookup
				require.NoError(t, json.NewDecoder(req.Body).Decode(&lookup))
				require.Equal(t, "host", lookup.LookupAttributes[0]["AttributeValue"])
				require.Equal(t, check.start.Unix(), lookup.StartTime)
				require.Equal(t, check.end.Unix(), lookup.EndTime)
				status, body := tc.status, tc.body
				switch calls {
				case 1:
					require.Empty(t, lookup.NextToken)
				case 2:
					require.Empty(t, lookup.NextToken)
					status, body = 200, `{"Events":[],"NextToken":"next"}`
				case 3:
					require.Equal(t, "next", lookup.NextToken)
					status, body = 200, `{"Events":[{"CloudTrailEvent":"{\"eventName\":\"Decrypt\"}"}]}`
				default:
					t.Fatal("unexpected request")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
			})
			events, err := lookupTrail(t.Context(), cfg, check)
			if tc.reason != "" {
				require.ErrorContains(t, err, tc.reason)
				require.NotContains(t, err.Error(), "private")
				require.Equal(t, 1, calls)
				return
			}
			require.NoError(t, err)
			require.Len(t, events, 1)
			require.Equal(t, "Decrypt", events[0].Name)
		})
	}
}

func TestAWSReadErrors(t *testing.T) {
	require.Equal(t, "AccessDenied", awsErrorCode([]byte("<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>")))
	require.Equal(t, "RequestLimitExceeded", awsErrorCode([]byte("<Response><Errors><Error><Code>RequestLimitExceeded</Code></Error></Errors></Response>")))
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	cfg := aws.Config{Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""), HTTPClient: fakeHTTP(func(req *http.Request) *http.Response {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}
	})}
	_, err := lookupTrail(ctx, cfg, deviceCheck{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
