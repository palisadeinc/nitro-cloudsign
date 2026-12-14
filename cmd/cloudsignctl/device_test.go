package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/palisadeinc/nitro-cloudsign/v2/internal/keypolicy"
	"github.com/stretchr/testify/require"
)

const exampleKey = "arn:aws:kms:eu-west-2:123456789012:key/12345678-1234-1234-1234-123456789012"

func examplePolicy() keypolicy.Inputs {
	return keypolicy.Inputs{
		Administrator: "arn:aws:iam::123456789012:role/administrator",
		Provisioner:   "arn:aws:iam::123456789012:role/provisioner",
		InstanceRole:  "arn:aws:iam::123456789012:role/signer",
		Certificates:  []string{strings.Repeat("ab", 48)},
		Strict:        []string{strings.Repeat("01", 48), strings.Repeat("02", 48), strings.Repeat("03", 48)},
	}
}

// The fixture uses the observed CloudTrail field names, base64 measurements,
// padded enclave ID and missing request parameters on denials.
func TestDeviceVerifyRecordedShape(t *testing.T) {
	data, err := os.ReadFile("testdata/cloudtrail-boot.json")
	require.NoError(t, err)
	readEvents := func(t *testing.T) []trailEvent {
		t.Helper()
		var events []trailEvent
		require.NoError(t, json.Unmarshal(data, &events))
		return events
	}
	location, err := parseKeyARN(exampleKey)
	require.NoError(t, err)
	for _, id := range []string{"i-0123456789abcdef0-enc1abcdef00000000", "i-0123456789abcdef0-enc01abcdef00000000"} {
		enclave, instance := canonicalEnclave(id)
		check := deviceCheck{key: exampleKey, hash: strings.Repeat("ab", 32), enclave: enclave, instance: instance, location: location, policy: examplePolicy(),
			start: time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC), end: time.Date(2026, 1, 1, 0, 0, 3, 0, time.UTC)}
		result, err := check.verify(readEvents(t))
		require.NoError(t, err)
		require.Equal(t, 4, result.denied)
		require.True(t, result.sameTick)
		require.Empty(t, result.warnings)
		require.Equal(t, readEvents(t)[0].ID, result.event.ID)
		otherRole := check.policy.InstanceRole + "-other"
		otherPCR := sha512.Sum384(append(make([]byte, 48), otherRole...))
		for name, mutate := range map[string]func(*trailEvent){
			"different account": func(e *trailEvent) { e.Account = strings.Repeat("0", 12) },
			"different region":  func(e *trailEvent) { e.Region = "eu-west-1" },
			"different issuer":  func(e *trailEvent) { e.Identity.SessionContext.Issuer.ARN = otherRole },
			"different session": func(e *trailEvent) { e.Identity.ARN += "1" },
			"different key":     func(e *trailEvent) { e.Request.Key = exampleKey[:len(exampleKey)-1] + "9" },
			"different hash":    func(e *trailEvent) { e.Request.Context["public_key_hash"] = strings.Repeat("cd", 32) },
			"extra context":     func(e *trailEvent) { e.Request.Context["extra"] = "value" },
			"zero PCR8":         func(e *trailEvent) { e.Details.Recipient.PCR8 = base64.StdEncoding.EncodeToString(make([]byte, 48)) },
			"unlisted PCR8":     func(e *trailEvent) { e.Details.Recipient.PCR8 = e.Details.Recipient.PCR1 },
			"another role PCR3": func(e *trailEvent) { e.Details.Recipient.PCR3 = base64.StdEncoding.EncodeToString(otherPCR[:]) },
			"before":            func(e *trailEvent) { e.Time = check.start.Add(-time.Second) },
			"after":             func(e *trailEvent) { e.Time = check.end.Add(time.Second) },
		} {
			t.Run(name, func(t *testing.T) {
				events := readEvents(t)
				mutate(&events[0])
				_, err := check.verify(events)
				require.Error(t, err)
			})
		}
		for _, tc := range []struct{ name, operation, module, code, want string }{
			{"unattested", "Decrypt", "", "", "successful Decrypt without"},
			{"other enclave", "GenerateDataKey", instance + "-enc2", "", "successful GenerateDataKey from another enclave"},
			{"denial", "PutKeyPolicy", "", "AccessDeniedException", "denied non-probe call PutKeyPolicy"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				events := readEvents(t)
				extra := events[0]
				extra.ID = "00000000-0000-4000-8000-000000000008"
				extra.Name, extra.ErrorCode, extra.Details.Recipient.Module = tc.operation, tc.code, tc.module
				if tc.name != "other enclave" {
					extra.Request.Context = nil
				}
				got, err := check.verify(append(events, extra))
				require.NoError(t, err)
				require.Equal(t, result.event, got.event)
				require.Equal(t, result.denied, got.denied)
				var out bytes.Buffer
				require.NoError(t, got.report(&out))
				require.Contains(t, out.String(), tc.want)
				require.Contains(t, out.String(), "Re-run policy check before approving")
				require.Contains(t, out.String(), "Verified CloudTrail event "+result.event.ID)
			})
		}
		for _, hash := range []string{check.hash, strings.Repeat("cd", 32)} {
			events := readEvents(t)
			extra := readEvents(t)[0]
			extra.ID = "00000000-0000-4000-8000-000000000009"
			extra.Request.Context["public_key_hash"] = hash
			_, err := check.verify(append(events, extra))
			require.ErrorContains(t, err, "more than one fingerprint announcement")
		}
		for diagnostic, mutate := range map[string]func(*trailEvent){
			"recipient account":   func(event *trailEvent) { event.Account = "" },
			"provisioning record": func(event *trailEvent) { event.Request.Key = "" },
			"operation":           func(event *trailEvent) { event.Name = "Decrypt" },
			"purpose":             func(event *trailEvent) { delete(event.Request.Context, "purpose") },
			"publicKeyHash":       func(event *trailEvent) { delete(event.Request.Context, "public_key_hash") },
			"enclave ID":          func(event *trailEvent) { event.Details.Recipient.Module = "i-0123456789abcdef1-enc01abcdef00000000" },
			"PCR8":                func(event *trailEvent) { event.Details.Recipient.PCR8 = "" },
			"PCR3":                func(event *trailEvent) { event.Details.Recipient.PCR3 = "" },
			"PCR1":                func(event *trailEvent) { event.Details.Recipient.PCR1 = "" },
			"session issuer":      func(event *trailEvent) { event.Identity.SessionContext.Issuer.ARN = "" },
		} {
			t.Run(diagnostic, func(t *testing.T) {
				records := readEvents(t)
				mutate(&records[0])
				_, err := check.verify(records)
				require.ErrorContains(t, err, diagnostic)
			})
		}
	}
}

func TestDeviceVerifyArguments(t *testing.T) {
	args := []string{"--key-arn", exampleKey, "--public-key-hash", strings.Repeat("ab", 32), "--enclave-id", "i-0123456789abcdef0-enc1", "--start", "2026-01-01T00:00:01Z", "--end", "2026-01-01T00:00:03Z"}
	for _, tc := range []struct {
		index         int
		value, reason string
	}{
		{0, "--unknown", "usage:"}, {1, "key", "key ARN"}, {3, "hash", "publicKeyHash"}, {5, "id", "enclave ID"}, {7, "invalid", "start time"}, {9, args[7], "boot window"},
	} {
		bad := append([]string{}, args...)
		bad[tc.index] = tc.value
		err := deviceVerifyCommand(t.Context(), bad, strings.NewReader(""), io.Discard)
		require.ErrorContains(t, err, tc.reason)
		require.NotContains(t, err.Error(), "Do not approve")
	}
	err := dispatch(t.Context(), []string{"device", "verify"}, strings.NewReader(""), io.Discard, io.Discard)
	require.ErrorContains(t, err, "usage:")
	require.NotContains(t, err.Error(), "Do not approve")
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	err = deviceVerifyCommand(ctx, args, strings.NewReader("bad"), io.Discard)
	require.ErrorContains(t, err, "JSON on stdin. Do not approve the device")
}
