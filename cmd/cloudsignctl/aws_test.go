package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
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
	const timeout = "CloudTrail lookup timed out. Narrow the boot window and retry"
	for _, tc := range []struct {
		name   string
		status int
		body   io.Reader
	}{
		{"retry", 503, strings.NewReader("")},
		{"pagination", 200, strings.NewReader(`{"NextToken":"next"}`)},
		{"read", 200, iotest.ErrReader(io.ErrUnexpectedEOF)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := aws.Config{Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""), HTTPClient: fakeHTTP(func(req *http.Request) *http.Response {
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(tc.body)}
			})}
			_, err := lookupTrail(ctx, cfg, deviceCheck{})
			require.EqualError(t, err, timeout)
		})
	}
	cfg := aws.Config{Credentials: aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
		return aws.Credentials{}, ctx.Err()
	})}
	_, err := lookupTrail(ctx, cfg, deviceCheck{})
	require.EqualError(t, err, "cannot load AWS credentials")
}
