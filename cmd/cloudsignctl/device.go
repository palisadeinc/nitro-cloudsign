package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/palisadeinc/nitro-cloudsign/v2/internal/keypolicy"
)

const announcePurpose = "cloudsign-device-fingerprint"

var (
	enclaveID  = regexp.MustCompile(`^(i-(?:[a-f0-9]{8}|[a-f0-9]{17}))-enc([a-f0-9]{1,16})$`)
	deviceHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
	eventID    = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
)

type deviceCheck struct {
	key, enclave, instance string
	start, end             time.Time
	location               keyLocation
	policy                 keypolicy.Inputs
}

type trailEvent struct {
	ID        string    `json:"eventID"`
	Time      time.Time `json:"eventTime"`
	Source    string    `json:"eventSource"`
	Name      string    `json:"eventName"`
	Region    string    `json:"awsRegion"`
	Account   string    `json:"recipientAccountId"`
	ErrorCode string    `json:"errorCode"`
	Identity  struct {
		ARN            string `json:"arn"`
		SessionContext struct {
			Issuer struct {
				ARN string `json:"arn"`
			} `json:"sessionIssuer"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
	Request struct {
		Key     string            `json:"keyId"`
		Context map[string]string `json:"encryptionContext"`
	} `json:"requestParameters"`
	Details struct {
		Recipient struct {
			Module string `json:"attestationDocumentModuleId"`
			PCR0   string `json:"attestationDocumentEnclaveImageDigest"`
			PCR1   string `json:"attestationDocumentEnclavePCR1"`
			PCR2   string `json:"attestationDocumentEnclavePCR2"`
			PCR3   string `json:"attestationDocumentEnclavePCR3"`
			PCR8   string `json:"attestationDocumentEnclavePCR8"`
		} `json:"recipient"`
	} `json:"additionalEventData"`
}

type trailResult struct {
	event    trailEvent
	denied   int
	sameTick bool
	warnings []string
}

func (result *trailResult) warn(event trailEvent, message string) {
	result.warnings = append(result.warnings, fmt.Sprintf("%s (event %s at %s)",
		message, event.ID, event.Time.UTC().Format(time.RFC3339)))
}

func canonicalEnclave(id string) (string, string) {
	parts := enclaveID.FindStringSubmatch(id)
	if len(parts) != 3 {
		return "", ""
	}
	return parts[1] + "-enc" + strings.Repeat("0", 16-len(parts[2])) + parts[2], parts[1]
}

func (check deviceCheck) sessionARN() string {
	_, role, _ := strings.Cut(check.policy.InstanceRole, ":role/")
	return "arn:" + check.location.partition + ":sts::" + check.location.account + ":assumed-role/" + path.Base(role) + "/" + check.instance
}

func (check deviceCheck) verify(events []trailEvent) (trailResult, error) {
	var result trailResult
	var foreignAnnouncement bool
	var attestedCalls int
	ticks := make(map[time.Time]bool)
	seen := make(map[string]trailEvent)
	for _, event := range events {
		if event.Source != "kms.amazonaws.com" || event.Time.Before(check.start) || event.Time.After(check.end) ||
			event.Identity.ARN != check.sessionARN() {
			continue
		}
		if !eventID.MatchString(event.ID) {
			return trailResult{}, errors.New("KMS event is missing a valid CloudTrail event ID")
		}
		if earlier, exists := seen[event.ID]; exists {
			if !reflect.DeepEqual(earlier, event) {
				return trailResult{}, errors.New("conflicting CloudTrail event IDs")
			}
			continue
		}
		seen[event.ID] = event
		result.sameTick = result.sameTick || ticks[event.Time]
		ticks[event.Time] = true
		if event.ErrorCode != "" {
			// Denied requests can omit the key, request parameters and
			// measurements. They are diagnostics for the session and window.
			if event.ErrorCode == "AccessDenied" || event.ErrorCode == "AccessDeniedException" {
				if isProbe(event.Name) {
					result.denied++
				} else {
					result.warn(event, "denied non-probe call "+event.Name)
				}
			}
			continue
		}
		purpose := event.Request.Context["purpose"]
		module, _ := canonicalEnclave(event.Details.Recipient.Module)
		if module != check.enclave {
			detail := " from another enclave"
			if module == "" {
				detail = " by the instance role session"
				if event.Name == "Decrypt" || event.Name == "GenerateDataKey" {
					detail = " without a valid enclave attestation ID"
				}
			}
			result.warn(event, "successful "+event.Name+detail)
			if purpose == announcePurpose {
				foreignAnnouncement = true
			}
			continue
		}
		attestedCalls++
		malformedAnnouncement := event.Name == "GenerateDataKey" && purpose != "cloudsign-store-data-key"
		if purpose != announcePurpose && !malformedAnnouncement {
			continue
		}
		if err := check.match(event); err != nil {
			return trailResult{}, err
		}
		if result.event.ID != "" && result.event.fingerprint() != event.fingerprint() {
			return trailResult{}, errors.New("CloudTrail announcements for the selected enclave have different fingerprints")
		}
		result.event = event
	}
	if result.event.ID == "" {
		if foreignAnnouncement {
			return trailResult{}, errors.New("CloudTrail attestation is missing the expected enclave ID")
		}
		return trailResult{}, errors.New("no successful fingerprint announcement found for the instance role session in the boot window")
	}
	if expected := 4 * attestedCalls; result.denied > expected {
		result.warnings = append(result.warnings, fmt.Sprintf("%d denied probe calls exceed the expected %d for %d successful attested calls by the selected enclave", result.denied, expected, attestedCalls))
	}
	return result, nil
}

func (event trailEvent) fingerprint() string {
	return event.Request.Context["public_key_hash"]
}

func isProbe(operation string) bool {
	switch operation {
	case "Decrypt", "GenerateDataKey", "Encrypt", "ReEncrypt":
		return true
	}
	return false
}

func (check deviceCheck) match(event trailEvent) error {
	r := event.Details.Recipient
	switch {
	case event.Account != check.location.account:
		return errors.New("CloudTrail recipient account differs from the key owner")
	case event.Region != check.location.region:
		return errors.New("CloudTrail region differs from the key region")
	case event.Identity.SessionContext.Issuer.ARN != check.policy.InstanceRole:
		return errors.New("CloudTrail session issuer differs from the instance role")
	case event.Request.Key != check.key:
		return errors.New("CloudTrail request key differs from the key ARN in the provisioning record")
	case event.Name != "GenerateDataKey":
		return errors.New("CloudTrail operation is different from GenerateDataKey")
	case event.Request.Context["purpose"] != announcePurpose:
		return errors.New("CloudTrail request is missing the fingerprint purpose")
	case len(event.Request.Context) != 2:
		return errors.New("CloudTrail encryption context must contain only purpose and public_key_hash")
	case !deviceHash.MatchString(event.fingerprint()):
		return errors.New("CloudTrail fingerprint must contain 64 lowercase hex characters")
	case !matchDigest(r.PCR8, check.policy.Certificates...):
		return errors.New("CloudTrail attestation is missing an approved PCR8 signing certificate measurement")
	case !matchDigest(r.PCR3, keypolicy.RoleMeasurement(check.policy.InstanceRole)):
		return errors.New("CloudTrail attestation is missing the expected PCR3 role measurement")
	}
	if check.policy.Strict != nil {
		for i, digest := range []string{r.PCR0, r.PCR1, r.PCR2} {
			if !matchDigest(digest, check.policy.Strict[i]) {
				return fmt.Errorf("CloudTrail attestation is missing the approved PCR%d measurement", i)
			}
		}
	}
	return nil
}

func matchDigest(encoded string, expected ...string) bool {
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != 48 {
		return false
	}
	value := hex.EncodeToString(decoded)
	for _, measurement := range expected {
		if strings.EqualFold(value, measurement) {
			return true
		}
	}
	return false
}

type trailLookup struct {
	LookupAttributes []map[string]string
	StartTime        int64
	EndTime          int64
	NextToken        string `json:",omitempty"`
}

func lookupError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("CloudTrail lookup timed out. Narrow the boot window and retry")
	}
	return err
}

func lookupTrail(ctx context.Context, cfg aws.Config, check deviceCheck) ([]trailEvent, error) {
	endpoint := "cloudtrail." + check.location.region + ".amazonaws.com"
	if check.location.partition == "aws-cn" {
		endpoint += ".cn"
	}
	request := trailLookup{
		LookupAttributes: []map[string]string{{"AttributeKey": "Username", "AttributeValue": check.instance}},
		StartTime:        check.start.Unix(), EndTime: check.end.Unix(),
	}
	var events []trailEvent
	seen := map[string]bool{}
	for {
		body, err := json.Marshal(request)
		if err != nil {
			return nil, err
		}
		reply, err := signedAWS(ctx, cfg, "cloudtrail", check.location.region, endpoint, "application/x-amz-json-1.1",
			"com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents", body)
		if err != nil {
			return nil, lookupError(err)
		}
		var page struct {
			Events    []struct{ CloudTrailEvent string }
			NextToken string
		}
		if err := json.Unmarshal(reply, &page); err != nil {
			return nil, errors.New("cannot decode CloudTrail LookupEvents response")
		}
		for _, record := range page.Events {
			var event trailEvent
			if err := json.Unmarshal([]byte(record.CloudTrailEvent), &event); err != nil {
				return nil, errors.New("cannot decode CloudTrail event")
			}
			events = append(events, event)
		}
		if page.NextToken == "" {
			return events, nil
		}
		if seen[page.NextToken] {
			return nil, errors.New("invalid CloudTrail pagination token")
		}
		seen[page.NextToken] = true
		request.NextToken = page.NextToken
		select {
		case <-time.After(550 * time.Millisecond):
		case <-ctx.Done():
			return nil, lookupError(ctx.Err())
		}
	}
}

type deviceLookup func(context.Context, deviceCheck) ([]trailEvent, error)

func lookupDeviceEvents(ctx context.Context, check deviceCheck) ([]trailEvent, error) {
	cfg, err := loadAdminConfig(ctx, check.location.region)
	if err != nil {
		return nil, errors.New("cannot configure administrator AWS credentials")
	}
	return lookupTrail(ctx, cfg, check)
}

func deviceVerifyCommand(ctx context.Context, args []string, input io.Reader, output, status io.Writer, lookup deviceLookup) error {
	check, err := parseDeviceArgs(args)
	if err != nil {
		return err
	}
	if err := runDeviceVerify(ctx, check, input, output, status, lookup); err != nil {
		return fmt.Errorf("%w. Do not approve the device", err)
	}
	return nil
}

func parseDeviceArgs(args []string) (deviceCheck, error) {
	flags := flag.NewFlagSet("device verify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var check deviceCheck
	flags.StringVar(&check.key, "key-arn", "", "KMS key ARN from the provisioning record")
	enclave := flags.String("enclave-id", "", "enclave ID from the launch")
	start := flags.String("start", "", "start of the boot window in RFC3339")
	end := flags.String("end", "", "end of the boot window in RFC3339")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || check.key == "" || *enclave == "" || *start == "" || *end == "" {
		return deviceCheck{}, errors.New("usage: cloudsignctl device verify --key-arn ARN --enclave-id ID --start TIME --end TIME < policy-inputs.json")
	}
	location, err := parseKeyARN(check.key)
	if err != nil {
		return deviceCheck{}, err
	}
	check.location = location
	check.enclave, check.instance = canonicalEnclave(*enclave)
	if check.enclave == "" {
		return deviceCheck{}, errors.New("supply a Nitro enclave ID")
	}
	check.start, err = time.Parse(time.RFC3339, *start)
	if err != nil {
		return deviceCheck{}, errors.New("invalid boot start time")
	}
	check.end, err = time.Parse(time.RFC3339, *end)
	if err != nil || !check.start.Before(check.end) || check.start.Nanosecond() != 0 || check.end.Nanosecond() != 0 {
		return deviceCheck{}, errors.New("use a boot window in whole RFC3339 seconds with start before end")
	}
	return check, nil
}

func runDeviceVerify(ctx context.Context, check deviceCheck, input io.Reader, output, status io.Writer, lookup deviceLookup) error {
	if err := readJSON(input, &check.policy, 32<<10); err != nil {
		return errors.New("device verify requires policy inputs as JSON on stdin")
	}
	if _, err := renderWithWarning(check.policy, status); err != nil {
		return err
	}
	if err := check.location.checkRole(check.policy.InstanceRole); err != nil {
		return err
	}
	events, err := lookup(ctx, check)
	if err != nil {
		return err
	}
	return check.verifyAndReport(events, output, status)
}

func (check deviceCheck) verifyAndReport(events []trailEvent, output, status io.Writer) error {
	result, err := check.verify(events)
	if err != nil {
		return err
	}

	for _, warning := range result.warnings {
		if _, err := fmt.Fprintf(status, "Warning: %s. Re-run policy check before approving.\n", warning); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(status, "Verified CloudTrail event %s at %s. Found %d denied probe calls for the role session in the boot window.\n",
		result.event.ID, result.event.Time.UTC().Format(time.RFC3339), result.denied)
	if err == nil && result.sameTick {
		_, err = fmt.Fprintln(status, "CloudTrail cannot show the order of calls recorded in the same second.")
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, result.event.fingerprint())
	return err
}
