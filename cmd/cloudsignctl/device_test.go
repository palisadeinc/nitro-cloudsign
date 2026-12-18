package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
		check := deviceCheck{key: exampleKey, enclave: enclave, instance: instance, location: location, policy: examplePolicy(),
			start: time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC), end: time.Date(2026, 1, 1, 0, 0, 3, 0, time.UTC)}
		result, err := check.verify(readEvents(t))
		require.NoError(t, err)
		require.Equal(t, 4, result.denied)
		require.True(t, result.sameTick)
		require.Empty(t, result.warnings)
		require.Equal(t, readEvents(t)[0].ID, result.event.ID)
		otherRole := check.policy.InstanceRole + "-other"
		otherPCR := sha512.Sum384(append(make([]byte, 48), otherRole...))
		for _, tc := range []struct {
			name, diagnostic string
			mutate           func(*trailEvent)
		}{
			{"different account", "recipient account differs", func(e *trailEvent) { e.Account = strings.Repeat("0", 12) }},
			{"different region", "region differs", func(e *trailEvent) { e.Region = "eu-west-1" }},
			{"different issuer", "session issuer differs", func(e *trailEvent) { e.Identity.SessionContext.Issuer.ARN = otherRole }},
			{"different session", "no successful fingerprint announcement", func(e *trailEvent) { e.Identity.ARN += "1" }},
			{"different key", "request key differs", func(e *trailEvent) { e.Request.Key = exampleKey[:len(exampleKey)-1] + "9" }},
			{"short fingerprint", "64 lowercase hex", func(e *trailEvent) { e.Request.Context["public_key_hash"] = strings.Repeat("f", 63) }},
			{"long fingerprint", "64 lowercase hex", func(e *trailEvent) { e.Request.Context["public_key_hash"] = strings.Repeat("f", 65) }},
			{"uppercase fingerprint", "64 lowercase hex", func(e *trailEvent) { e.Request.Context["public_key_hash"] = strings.Repeat("F", 64) }},
			{"non-hex fingerprint", "64 lowercase hex", func(e *trailEvent) { e.Request.Context["public_key_hash"] = strings.Repeat("g", 64) }},
			{"extra context", "only purpose and public_key_hash", func(e *trailEvent) { e.Request.Context["extra"] = "value" }},
			{"zero PCR8", "approved PCR8", func(e *trailEvent) { e.Details.Recipient.PCR8 = base64.StdEncoding.EncodeToString(make([]byte, 48)) }},
			{"unlisted PCR8", "approved PCR8", func(e *trailEvent) { e.Details.Recipient.PCR8 = e.Details.Recipient.PCR1 }},
			{"another role PCR3", "expected PCR3", func(e *trailEvent) { e.Details.Recipient.PCR3 = base64.StdEncoding.EncodeToString(otherPCR[:]) }},
			{"before", "no successful fingerprint announcement", func(e *trailEvent) { e.Time = check.start.Add(-time.Second) }},
			{"after", "no successful fingerprint announcement", func(e *trailEvent) { e.Time = check.end.Add(time.Second) }},
			{"recipient account", "recipient account differs", func(e *trailEvent) { e.Account = "" }},
			{"provisioning record", "request key differs", func(e *trailEvent) { e.Request.Key = "" }},
			{"operation", "operation is different", func(e *trailEvent) { e.Name = "Decrypt" }},
			{"purpose", "missing the fingerprint purpose", func(e *trailEvent) { delete(e.Request.Context, "purpose") }},
			{"missing hash", "only purpose and public_key_hash", func(e *trailEvent) { delete(e.Request.Context, "public_key_hash") }},
			{"enclave ID", "expected enclave ID", func(e *trailEvent) { e.Details.Recipient.Module = "i-0123456789abcdef1-enc01abcdef00000000" }},
			{"PCR8", "approved PCR8", func(e *trailEvent) { e.Details.Recipient.PCR8 = "" }},
			{"PCR3", "expected PCR3", func(e *trailEvent) { e.Details.Recipient.PCR3 = "" }},
			{"PCR0", "approved PCR0", func(e *trailEvent) { e.Details.Recipient.PCR0 = "" }},
			{"PCR2", "approved PCR2", func(e *trailEvent) { e.Details.Recipient.PCR2 = "" }},
			{"PCR1", "approved PCR1", func(e *trailEvent) { e.Details.Recipient.PCR1 = "" }},
			{"session issuer", "session issuer differs", func(e *trailEvent) { e.Identity.SessionContext.Issuer.ARN = "" }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				events := readEvents(t)
				tc.mutate(&events[0])
				var stdout bytes.Buffer
				err := check.verifyAndReport(events, &stdout, io.Discard)
				require.ErrorContains(t, err, tc.diagnostic)
				require.Empty(t, stdout.String())
			})
		}
		for _, tc := range []struct{ name, operation, module, code, want string }{
			{"unattested", "Decrypt", "", "", "successful Decrypt without"},
			{"unattested data key", "GenerateDataKey", "", "", "successful GenerateDataKey without"},
			{"other enclave", "GenerateDataKey", instance + "-enc2", "", "successful GenerateDataKey from another enclave"},
			{"policy change", "PutKeyPolicy", "", "", "successful PutKeyPolicy by the instance role session"},
			{"denial", "PutKeyPolicy", "", "AccessDeniedException", "denied non-probe call PutKeyPolicy"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				events := readEvents(t)
				extra := readEvents(t)[0]
				extra.ID = "00000000-0000-4000-8000-000000000008"
				extra.Name, extra.ErrorCode, extra.Details.Recipient.Module = tc.operation, tc.code, tc.module
				if tc.name == "other enclave" {
					extra.Request.Context["public_key_hash"] = strings.Repeat("cd", 32)
				} else {
					extra.Request.Context = nil
				}
				got, err := check.verify(append(events, extra))
				require.NoError(t, err)
				require.Equal(t, result.event, got.event)
				require.Equal(t, result.denied, got.denied)
				var stdout, out bytes.Buffer
				require.NoError(t, check.verifyAndReport(append(events, extra), &stdout, &out))
				require.Equal(t, strings.Repeat("ab", 32)+"\n", stdout.String())
				require.True(t, strings.HasPrefix(out.String(), "Warning: "+tc.want))
				require.Contains(t, out.String(), "event "+extra.ID+" at "+extra.Time.UTC().Format(time.RFC3339))
				require.Contains(t, out.String(), "Re-run policy check before approving")
				require.Contains(t, out.String(), "Verified CloudTrail event "+result.event.ID)
			})
		}
		t.Run("four probes per successful attested call", func(t *testing.T) {
			events := readEvents(t)
			// The fixture has three successes and one set of four denials.
			for i := range 9 {
				probe := events[1+i%4]
				probe.ID = fmt.Sprintf("00000000-0000-4000-8000-%012d", i+8)
				events = append(events, probe)
			}
			var stdout, status bytes.Buffer
			require.NoError(t, check.verifyAndReport(events[:len(events)-1], &stdout, &status))
			require.Equal(t, strings.Repeat("ab", 32)+"\n", stdout.String())
			require.Contains(t, status.String(), "Found 12 denied probe calls")
			require.NotContains(t, status.String(), "Warning:")
			stdout.Reset()
			status.Reset()
			require.NoError(t, check.verifyAndReport(events, &stdout, &status))
			require.Equal(t, strings.Repeat("ab", 32)+"\n", stdout.String())
			require.Contains(t, status.String(), "Warning: 13 denied probe calls exceed the expected 12")
			require.Contains(t, status.String(), "Re-run policy check before approving")
			require.Contains(t, status.String(), "Verified CloudTrail event "+result.event.ID)

			other := events[0]
			other.ID = "00000000-0000-4000-8000-000000000017"
			other.Details.Recipient.Module = instance + "-enc2"
			status.Reset()
			require.NoError(t, check.verifyAndReport(append(events, other, events[0]), io.Discard, &status))
			require.Contains(t, status.String(), "13 denied probe calls exceed the expected 12")
		})
		t.Run("repeated announcements", func(t *testing.T) {
			events := readEvents(t)
			extra := readEvents(t)[0]
			extra.ID = "00000000-0000-4000-8000-000000000009"
			var stdout bytes.Buffer
			require.NoError(t, check.verifyAndReport(append(events, extra), &stdout, io.Discard))
			require.Equal(t, strings.Repeat("ab", 32)+"\n", stdout.String())
			stdout.Reset()
			extra.Request.Context["public_key_hash"] = strings.Repeat("cd", 32)
			require.NoError(t, check.verifyAndReport([]trailEvent{extra}, &stdout, io.Discard))
			require.Equal(t, strings.Repeat("cd", 32)+"\n", stdout.String())
			stdout.Reset()
			err := check.verifyAndReport(append(events, extra), &stdout, io.Discard)
			require.ErrorContains(t, err, "different fingerprints")
			require.Empty(t, stdout.String())
			extra.ID = events[0].ID
			err = check.verifyAndReport(append(events, extra), &stdout, io.Discard)
			require.ErrorContains(t, err, "conflicting CloudTrail event IDs")
			require.Empty(t, stdout.String())
			extra = readEvents(t)[0]
			extra.ID = "00000000-0000-4000-8000-000000000009"
			extra.Details.Recipient.PCR3 = ""
			err = check.verifyAndReport(append(events, extra), &stdout, io.Discard)
			require.ErrorContains(t, err, "expected PCR3")
			require.Empty(t, stdout.String())
		})
	}
}

func TestDeviceVerifyDispatchStreams(t *testing.T) {
	data, err := os.ReadFile("testdata/cloudtrail-boot.json")
	require.NoError(t, err)
	var events []trailEvent
	require.NoError(t, json.Unmarshal(data, &events))
	denied := events[1]
	denied.ID = "00000000-0000-4000-8000-000000000008"
	denied.Name = "PutKeyPolicy"
	lookup := func(context.Context, deviceCheck) ([]trailEvent, error) {
		return append(events, denied), nil
	}

	input, err := json.Marshal(examplePolicy())
	require.NoError(t, err)
	args := []string{"device", "verify", "--key-arn", exampleKey,
		"--enclave-id", events[0].Details.Recipient.Module,
		"--start", "2026-01-01T00:00:01Z", "--end", "2026-01-01T00:00:03Z"}
	var stdout, stderr bytes.Buffer
	require.NoError(t, dispatch(t.Context(), args, bytes.NewReader(input), &stdout, &stderr, lookup))
	require.Equal(t, strings.Repeat("ab", 32)+"\n", stdout.String())
	require.Equal(t, "Warning: denied non-probe call PutKeyPolicy (event "+denied.ID+" at 2026-01-01T00:00:02Z). Re-run policy check before approving.\n"+
		"Verified CloudTrail event "+events[0].ID+" at 2026-01-01T00:00:02Z. Found 4 denied probe calls for the role session in the boot window.\n"+
		"CloudTrail cannot show the order of calls recorded in the same second.\n", stderr.String())

	shared := examplePolicy()
	shared.Provisioner = shared.Administrator
	input, err = json.Marshal(shared)
	require.NoError(t, err)
	var sharedOut, sharedStatus bytes.Buffer
	require.NoError(t, dispatch(t.Context(), args, bytes.NewReader(input), &sharedOut, &sharedStatus, lookup))
	require.Equal(t, stdout.String(), sharedOut.String())
	require.Equal(t, sharedPrincipalWarning+stderr.String(), sharedStatus.String())

	events[0].Details.Recipient.PCR8 = ""
	sharedOut.Reset()
	err = dispatch(t.Context(), args, bytes.NewReader(input), &sharedOut, io.Discard, lookup)
	require.ErrorContains(t, err, "PCR8")
	require.ErrorContains(t, err, "Do not approve the device")
	require.Empty(t, sharedOut.String())
}

func TestDeviceVerifyArguments(t *testing.T) {
	args := []string{"--key-arn", exampleKey, "--enclave-id", "i-0123456789abcdef0-enc1", "--start", "2026-01-01T00:00:01Z", "--end", "2026-01-01T00:00:03Z"}
	for _, tc := range []struct {
		index         int
		value, reason string
	}{
		{0, "--unknown", "usage:"}, {1, "key", "key ARN"}, {3, "id", "enclave ID"}, {5, "invalid", "start time"}, {7, args[5], "boot window"},
	} {
		bad := append([]string{}, args...)
		bad[tc.index] = tc.value
		err := deviceVerifyCommand(t.Context(), bad, strings.NewReader(""), io.Discard, io.Discard, lookupDeviceEvents)
		require.ErrorContains(t, err, tc.reason)
		require.NotContains(t, err.Error(), "Do not approve")
	}
	_, err := parseDeviceArgs(args)
	require.NoError(t, err)
	_, err = parseDeviceArgs(append(args, "--public-key-hash", strings.Repeat("ab", 32)))
	require.ErrorContains(t, err, "usage:")
	err = dispatch(t.Context(), []string{"device", "verify"}, strings.NewReader(""), io.Discard, io.Discard, lookupDeviceEvents)
	require.ErrorContains(t, err, "usage:")
	require.NotContains(t, err.Error(), "Do not approve")
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	var stdout bytes.Buffer
	err = dispatch(ctx, append([]string{"device", "verify"}, args...), strings.NewReader("bad"), &stdout, io.Discard, lookupDeviceEvents)
	require.Empty(t, stdout.String())
	require.ErrorContains(t, err, "JSON on stdin. Do not approve the device")
}
