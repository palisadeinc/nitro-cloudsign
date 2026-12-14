package main

import (
	"encoding/json"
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
