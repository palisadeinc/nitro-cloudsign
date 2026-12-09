package configblob

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// Version is both the envelope and plaintext schema version.
	Version = 1
	// MaxBlobSize bounds the entire serialized envelope, before decoding.
	MaxBlobSize = 64 * 1024
	// MaxConfigSize bounds the entire serialized plaintext document.
	MaxConfigSize = 32 * 1024
)

// PairingKey contains the pairing fields other than the API address, which
// lives in Config.APIAddress. ClientSecret may be empty for an already-paired
// device; boot must check persisted pairing state before accepting its absence.
type PairingKey struct {
	DeviceID      string `json:"deviceId"`
	ClientID      string `json:"clientId"`
	ClientSecret  string `json:"clientSecret"` //nolint:gosec // Configuration DTO, not a hardcoded secret.
	Auth0Domain   string `json:"auth0Domain"`
	Auth0Audience string `json:"auth0Audience"`
}

// Config is the authenticated plaintext. It contains no host overrides or
// defaults. Sequence zero is valid; rollback enforcement belongs to the store.
type Config struct {
	Version         int        `json:"version"`
	KeyARN          string     `json:"keyArn"`
	Pairing         PairingKey `json:"pairing"`
	DBDataSource    string     `json:"dbDataSource"`
	TSMDBDataSource string     `json:"tsmDbDataSource"`
	TSMType         string     `json:"tsmType"`
	SignModeActive  bool       `json:"signModeActive"`
	APIAddress      string     `json:"apiAddress"`
	Sequence        uint64     `json:"sequence"`
}

var (
	keyARNPattern      = regexp.MustCompile(`^arn:aws(?:-us-gov|-cn)?:kms:[a-z0-9]+(?:-[a-z0-9]+)+:[0-9]{12}:key/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$`)
	databaseURLPattern = regexp.MustCompile(`^postgres://[^:]+:[^@]+@[^:]+:\d+/\w+\?sslmode=verify-full$`)
	databaseNamePath   = regexp.MustCompile(`^/\w+$`)
)

// Validate checks the provisioning contract without network access. Errors
// identify fields, never their contents (which may contain credentials).
func (c Config) Validate() error {
	for _, value := range []string{c.KeyARN, c.Pairing.DeviceID, c.Pairing.ClientID, c.Pairing.ClientSecret, c.Pairing.Auth0Domain, c.Pairing.Auth0Audience, c.DBDataSource, c.TSMDBDataSource, c.TSMType, c.APIAddress} {
		if !utf8.ValidString(value) {
			return errors.New("configblob: config strings must be valid UTF-8")
		}
	}
	switch {
	case c.Version != Version:
		return errors.New("configblob: unsupported config version")
	case !keyARNPattern.MatchString(c.KeyARN):
		return errors.New("configblob: keyArn must be a full KMS key ARN")
	case !nonBlank(c.Pairing.DeviceID):
		return errors.New("configblob: pairing.deviceId is required")
	case !nonBlank(c.Pairing.ClientID):
		return errors.New("configblob: pairing.clientId is required")
	case !validDomain(c.Pairing.Auth0Domain):
		return errors.New("configblob: pairing.auth0Domain must be a hostname")
	case !nonBlank(c.Pairing.Auth0Audience):
		return errors.New("configblob: pairing.auth0Audience is required")
	case !verifiesDatabaseServer(c.DBDataSource):
		return errors.New("configblob: dbDataSource must be postgres://USER:PASSWORD@HOST:PORT/DATABASE?sslmode=verify-full")
	case !verifiesDatabaseServer(c.TSMDBDataSource):
		return errors.New("configblob: tsmDbDataSource must be postgres://USER:PASSWORD@HOST:PORT/DATABASE?sslmode=verify-full")
	case c.TSMType != "legacy":
		return errors.New("configblob: tsmType must be legacy")
	case !validAPIAddress(c.APIAddress):
		return errors.New("configblob: apiAddress must be an absolute HTTPS URL without credentials, query or fragment")
	}
	return nil
}

func nonBlank(s string) bool { return utf8.ValidString(s) && strings.TrimSpace(s) != "" }

func validDomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			allowed := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-'
			if !allowed {
				return false
			}
		}
	}
	return true
}

func validAPIAddress(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.Contains(s, "#") && utf8.ValidString(s)
}

// Require the complete supported URL shape and inspect the parsed URL too.
// A substring match could mistake credentials or a fragment for TLS settings.
func verifiesDatabaseServer(dataSource string) bool {
	if !databaseURLPattern.MatchString(dataSource) || strings.Count(dataSource, "@") != 1 {
		return false
	}
	parsed, err := url.Parse(dataSource)
	if err != nil {
		return false
	}
	if _, hasPassword := parsed.User.Password(); !hasPassword {
		return false
	}
	if parsed.Hostname() == "" || strings.Contains(parsed.Hostname(), ",") {
		return false
	}
	port, err := strconv.ParseUint(parsed.Port(), 10, 16)
	if err != nil || port == 0 {
		return false
	}
	return databaseNamePath.MatchString(parsed.Path) && parsed.RawQuery == "sslmode=verify-full" && parsed.Fragment == "" && parsed.RawFragment == "" && !strings.HasSuffix(dataSource, "#")
}

// DecodeConfig strictly decodes and validates a plaintext provisioning document.
// Every field is required, including false/zero/empty-secret values. No unknown,
// duplicate, case-folded, null, or trailing bytes (even whitespace) are accepted.
func DecodeConfig(data []byte) (Config, error) {
	var c Config
	fields, err := decodeObject(data, MaxConfigSize, &c, []string{"version", "keyArn", "pairing", "dbDataSource", "tsmDbDataSource", "tsmType", "signModeActive", "apiAddress", "sequence"})
	if err != nil {
		return Config{}, err
	}
	if _, err = decodeObject(fields["pairing"], MaxConfigSize, &c.Pairing, []string{"deviceId", "clientId", "clientSecret", "auth0Domain", "auth0Audience"}); err != nil {
		return Config{}, err
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func decodeObject(data []byte, limit int, target any, names []string) (map[string]json.RawMessage, error) {
	if len(data) == 0 || len(data) > limit || !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return nil, errors.New("configblob: invalid JSON size or encoding")
	}
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		allowed[name] = true
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("configblob: expected JSON object")
	}
	fields := make(map[string]json.RawMessage, len(names))
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return nil, errors.New("configblob: invalid JSON member")
		}
		name, ok := token.(string)
		if !ok || !allowed[name] {
			return nil, errors.New("configblob: unknown JSON field")
		}
		if _, exists := fields[name]; exists {
			return nil, errors.New("configblob: duplicate JSON field")
		}
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil || bytes.Equal(raw, []byte("null")) {
			return nil, errors.New("configblob: invalid or null JSON field")
		}
		fields[name] = raw
	}
	if _, err = d.Token(); err != nil || d.InputOffset() != int64(len(data)) {
		return nil, errors.New("configblob: invalid or trailing JSON bytes")
	}
	if len(fields) != len(names) {
		return nil, errors.New("configblob: missing JSON field")
	}
	if err = json.Unmarshal(data, target); err != nil {
		return nil, errors.New("configblob: invalid JSON field type")
	}
	return fields, nil
}

// encoding/json replaces unpaired UTF-16 surrogate escapes with U+FFFD.
// Refuse that lossy conversion while accepting actual U+FFFD characters,
// valid surrogate pairs, and literal backslash-u text in opaque credentials.
func validUnicodeEscapes(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		if i+1 >= len(data) {
			return false
		}
		if data[i+1] != 'u' {
			i++
			continue
		}
		code, ok := unicodeEscape(data[i:])
		if !ok {
			return false
		}
		switch {
		case code >= 0xd800 && code <= 0xdbff:
			low, ok := unicodeEscape(data[i+6:])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 11
		case code >= 0xdc00 && code <= 0xdfff:
			return false
		default:
			i += 5
		}
	}
	return true
}

func unicodeEscape(data []byte) (uint64, bool) {
	if len(data) < 6 || data[0] != '\\' || data[1] != 'u' {
		return 0, false
	}
	code, err := strconv.ParseUint(string(data[2:6]), 16, 16)
	return code, err == nil
}
