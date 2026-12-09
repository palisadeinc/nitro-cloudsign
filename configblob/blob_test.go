package configblob

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const testARN = "arn:aws:kms:eu-west-2:123456789012:key/12345678-1234-1234-1234-123456789012"

func validConfig() Config {
	return Config{Version: 1, KeyARN: testARN, Pairing: PairingKey{DeviceID: "device", ClientID: "client", ClientSecret: "secret", Auth0Domain: "tenant.auth0.com", Auth0Audience: "https://api.example.com"}, DBDataSource: "postgres://user:password@db.example.com:5432/cloudsign?sslmode=verify-full", TSMDBDataSource: "postgres://user:password@db.example.com:5432/tsm?sslmode=verify-full", TSMType: "legacy", SignModeActive: true, APIAddress: "https://api.example.com", Sequence: 1}
}

// This stateful fake copies the random key and checks the exact KMS boundary.
// It intentionally permits a changed wrapped key so GCM's independent binding
// of the wrapper is exercised, rather than delegated to the fake.
type keyService struct {
	t              testing.TB
	key            [32]byte
	wraps, unwraps int
	err            error
}

func (k *keyService) Wrap(_ context.Context, arn string, key [32]byte, ec map[string]string) ([]byte, error) {
	k.wraps++
	require.Equal(k.t, testARN, arn)
	require.Equal(k.t, map[string]string{"purpose": "cloudsign-config-blob-key"}, ec)
	k.key = key
	return []byte("wrapped-key"), k.err
}

func (k *keyService) Unwrap(_ context.Context, arn string, _ []byte, ec map[string]string) ([32]byte, error) {
	k.unwraps++
	require.NotEmpty(k.t, arn)
	require.Equal(k.t, map[string]string{"purpose": "cloudsign-config-blob-key"}, ec)
	return k.key, k.err
}

func TestSealOpen(t *testing.T) {
	for _, secret := range []string{"secret", ""} {
		t.Run("secret="+secret, func(t *testing.T) {
			c := validConfig()
			c.Pairing.ClientSecret = secret
			k := &keyService{t: t}
			blob, err := Seal(t.Context(), c, k)
			require.NoError(t, err)
			var sealed map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(blob, &sealed))
			var ciphertext []byte
			require.NoError(t, json.Unmarshal(sealed["ciphertext"], &ciphertext))
			require.NotContains(t, string(ciphertext), "password")
			require.NotEqual(t, [32]byte{}, k.key)
			got, err := Open(t.Context(), blob, k)
			require.NoError(t, err)
			require.Equal(t, c, got)
			second, err := Seal(t.Context(), c, k)
			require.NoError(t, err)
			require.NotEqual(t, blob, second)
		})
	}
}

func invalidConfigs() map[string]func(*Config) {
	return map[string]func(*Config){
		"version":         func(c *Config) { c.Version = 2 },
		"missing key":     func(c *Config) { c.KeyARN = "" },
		"alias":           func(c *Config) { c.KeyARN = "arn:aws:kms:eu-west-2:123456789012:alias/signer" },
		"account":         func(c *Config) { c.KeyARN = strings.Replace(testARN, "123456789012", "abc", 1) },
		"service":         func(c *Config) { c.KeyARN = strings.Replace(testARN, ":kms:", ":s3:", 1) },
		"device":          func(c *Config) { c.Pairing.DeviceID = " " },
		"client":          func(c *Config) { c.Pairing.ClientID = "" },
		"auth domain":     func(c *Config) { c.Pairing.Auth0Domain = "https://tenant.auth0.com" },
		"auth audience":   func(c *Config) { c.Pairing.Auth0Audience = "" },
		"in process":      func(c *Config) { c.TSMType = "palisade" },
		"unknown tsm":     func(c *Config) { c.TSMType = "other" },
		"empty tsm":       func(c *Config) { c.TSMType = "" },
		"api empty":       func(c *Config) { c.APIAddress = "" },
		"api http":        func(c *Config) { c.APIAddress = "http://api.example.com" },
		"api credentials": func(c *Config) { c.APIAddress = "https://user:secret@api.example.com" },
		"api fragment":    func(c *Config) { c.APIAddress = "https://api.example.com/#x" },
		"api query":       func(c *Config) { c.APIAddress = "https://api.example.com/?x=y" },
		"api port range":  func(c *Config) { c.APIAddress = "https://api.example.com:65536" },
		"api huge port":   func(c *Config) { c.APIAddress = "https://api.example.com:99999999999999999999" },
	}
}

// forge uses the wire contract directly, bypassing Seal's validation, so Open
// must validate authentic but invalid plaintext from a provisioning client.
func forge(tb testing.TB, plaintext []byte, k *keyService, aadVersion int, aadPurpose string) []byte {
	tb.Helper()
	block, err := aes.NewCipher(k.key[:])
	require.NoError(tb, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(tb, err)
	h := map[string]any{"version": 1, "purpose": "cloudsign-config-blob", "keyArn": testARN, "wrappedKey": []byte("wrapped-key")}
	// AAD is compact JSON with this fixed field order.
	aad, err := json.Marshal(struct {
		Version    int    `json:"version"`
		Purpose    string `json:"purpose"`
		KeyARN     string `json:"keyArn"`
		WrappedKey []byte `json:"wrappedKey"`
	}{aadVersion, aadPurpose, testARN, []byte("wrapped-key")})
	require.NoError(tb, err)
	nonce := make([]byte, 12)
	h["nonce"] = nonce
	h["ciphertext"] = gcm.Seal(nil, nonce, plaintext, aad)
	b, err := json.Marshal(h)
	require.NoError(tb, err)
	return b
}

func TestValidateBeforeSealAndAfterOpen(t *testing.T) {
	cases := invalidConfigs()
	dsns := []string{"", "host=db user=user password=password sslmode=verify-full", "postgres://user:password@db:5432/db", "postgres://user:password@db:5432/db?sslmode=disable", "postgres://user:password@db:5432/db?sslmode=require", "postgres://user:password@db:5432/db?sslmode=verify-ca", "postgres://user:password@db:5432/db?sslmode=verify-full&sslmode=disable", "postgres://user:password@db:5432/db?sslmode=verify-full#sslmode=disable", "postgres://user:password@db:5432/db?sslmode=verify-full#", "postgres://user:password@db:5432/db?sslmode=verify-full&host=evil", "postgres://user:password@db/db?sslmode=verify-full", "postgres://user:password@:5432/db?sslmode=verify-full"}
	dsns = append(dsns,
		"mysql://user:password@db:5432/db?sslmode=verify-full",
		"postgresql://user:password@db:5432/db?sslmode=verify-full",
		"postgres://:password@db:5432/db?sslmode=verify-full",
		"postgres://user:@db:5432/db?sslmode=verify-full",
		"postgres://user@db:5432/db?sslmode=verify-full",
		"postgres://user:password@db:port/db?sslmode=verify-full",
		"postgres://user:password@db:5432/db-name?sslmode=verify-full",
		"postgres://user:password@db:5432/db/path?sslmode=verify-full",
		"postgres://user:password@db:5432/db?sslmode=verify%2Dfull",
		"postgres://user:password@db:5432/db?sslmode=VERIFY-FULL",
		"postgres://user:password@db.example.com,other.example.com:5432/db?sslmode=verify-full",
		"postgres://user:password@,db.example.com:5432/db?sslmode=verify-full",
		"postgres://user:password@db.example.com,:5432/db?sslmode=verify-full",
		"postgres://user:password@db.example.com,,other.example.com:5432/db?sslmode=verify-full",
		"postgres://user:password@,:5432/db?sslmode=verify-full",
		"postgres://user:password@db:0/db?sslmode=verify-full",
		"postgres://user:password@db:65536/db?sslmode=verify-full",
		"postgres://user:password@db:99999999999999999999/db?sslmode=verify-full",
		"postgres://user@first.example.com:5432,other.example.com@db.example.com:5432/db?sslmode=verify-full",
		"postgres://user:pa@ss@db.example.com:5432/db?sslmode=verify-full",
		"postgres://us@er:password@db.example.com:5432/db?sslmode=verify-full",
	)
	for _, field := range []string{"db", "tsm_db"} {
		for _, dsn := range dsns {
			cases[field+"="+dsn] = func(c *Config) {
				if field == "db" {
					c.DBDataSource = dsn
				} else {
					c.TSMDBDataSource = dsn
				}
			}
		}
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := validConfig()
			change(&c)
			k := &keyService{t: t}
			_, err := Seal(t.Context(), c, k)
			require.Error(t, err)
			require.Zero(t, k.wraps)
			require.NotContains(t, err.Error(), "password")
			p, err := json.Marshal(c)
			require.NoError(t, err)
			got, err := Open(t.Context(), forge(t, p, k, 1, "cloudsign-config-blob"), k)
			require.Error(t, err)
			require.Equal(t, Config{}, got)
		})
	}
}

func TestOpenRefusals(t *testing.T) {
	changes := map[string]func(map[string]any){
		"version":           func(m map[string]any) { m["version"] = 2 },
		"purpose":           func(m map[string]any) { m["purpose"] = "cloudsign-store-data-key" },
		"ciphertext":        func(m map[string]any) { m["ciphertext"] = bytes.Repeat([]byte{1}, 32) },
		"wrapped key":       func(m map[string]any) { m["wrappedKey"] = []byte("tampered") },
		"key ARN":           func(m map[string]any) { m["keyArn"] = strings.Replace(testARN, "eu-west-2", "eu-west-1", 1) },
		"nonce":             func(m map[string]any) { m["nonce"] = make([]byte, 11) },
		"empty wrapped key": func(m map[string]any) { m["wrappedKey"] = "" },
		"large wrapped key": func(m map[string]any) { m["wrappedKey"] = make([]byte, 6145) },
		"short ciphertext":  func(m map[string]any) { m["ciphertext"] = []byte{1} },
		"unknown":           func(m map[string]any) { m["extra"] = 1 },
		"null":              func(m map[string]any) { m["version"] = nil },
		"missing":           func(m map[string]any) { delete(m, "version") },
		"case":              func(m map[string]any) { m["Version"] = m["version"]; delete(m, "version") },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			k := &keyService{t: t}
			b, err := Seal(t.Context(), validConfig(), k)
			require.NoError(t, err)
			var m map[string]any
			require.NoError(t, json.Unmarshal(b, &m))
			change(m)
			b, err = json.Marshal(m)
			require.NoError(t, err)
			got, err := Open(t.Context(), b, k)
			require.Error(t, err)
			require.Equal(t, Config{}, got)
		})
	}
	k := &keyService{t: t}
	b, err := Seal(t.Context(), validConfig(), k)
	require.NoError(t, err)
	for name, data := range map[string][]byte{"trailing object": append(bytes.Clone(b), []byte("{}")...), "trailing whitespace": append(bytes.Clone(b), '\n'), "duplicate": bytes.Replace(b, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1), "too large": bytes.Repeat([]byte{' '}, MaxBlobSize+1), "empty": nil} {
		t.Run(name, func(t *testing.T) { _, err := Open(t.Context(), data, k); require.Error(t, err) })
	}
	p, err := json.Marshal(validConfig())
	require.NoError(t, err)
	for _, aad := range []struct {
		version int
		purpose string
	}{{2, "cloudsign-config-blob"}, {1, "wrong-purpose"}} {
		_, err = Open(t.Context(), forge(t, p, k, aad.version, aad.purpose), k)
		require.Error(t, err)
	}
}

func TestPlaintextDecoderRefusals(t *testing.T) {
	p, err := json.Marshal(validConfig())
	require.NoError(t, err)
	cases := map[string][]byte{
		"unknown":          bytes.Replace(p, []byte(`"version":1`), []byte(`"unknown":0,"version":1`), 1),
		"nested unknown":   bytes.Replace(p, []byte(`"deviceId"`), []byte(`"unknown":0,"deviceId"`), 1),
		"duplicate":        bytes.Replace(p, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		"nested duplicate": bytes.Replace(p, []byte(`"deviceId"`), []byte(`"deviceId":"other","deviceId"`), 1),
		"missing bool":     bytes.Replace(p, []byte(`"signModeActive":true,`), nil, 1),
		"null bool":        bytes.Replace(p, []byte(`"signModeActive":true`), []byte(`"signModeActive":null`), 1),
		"missing seq":      bytes.Replace(p, []byte(`,"sequence":1`), nil, 1),
		"negative seq":     bytes.Replace(p, []byte(`"sequence":1`), []byte(`"sequence":-1`), 1),
		"overflow seq":     bytes.Replace(p, []byte(`"sequence":1`), []byte(`"sequence":18446744073709551616`), 1),
		"trailing":         append(bytes.Clone(p), 'x'),
		"whitespace":       append(bytes.Clone(p), '\n'),
		"size":             bytes.Repeat([]byte{' '}, MaxConfigSize+1),
		"null":             []byte(`null`),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeConfig(data)
			require.Error(t, err)
			k := &keyService{t: t}
			_, err = Open(t.Context(), forge(t, data, k, 1, "cloudsign-config-blob"), k)
			require.Error(t, err)
		})
	}
}

func TestLimitsAndKeyErrors(t *testing.T) {
	c := validConfig()
	c.Pairing.ClientSecret = strings.Repeat("s", MaxConfigSize)
	k := &keyService{t: t}
	_, err := Seal(t.Context(), c, k)
	require.Error(t, err)
	require.Zero(t, k.wraps)
	k.err = errors.New("key unavailable")
	_, err = Seal(t.Context(), validConfig(), k)
	require.ErrorIs(t, err, k.err)
	k.err = nil
	b, err := Seal(t.Context(), validConfig(), k)
	require.NoError(t, err)
	k.err = errors.New("unwrap unavailable")
	_, err = Open(t.Context(), b, k)
	require.ErrorIs(t, err, k.err)
	k.err = nil
	k.key[0] ^= 1
	_, err = Open(t.Context(), b, k)
	require.Error(t, err)
}

func FuzzDecode(f *testing.F) {
	p, err := json.Marshal(validConfig())
	require.NoError(f, err)
	f.Add(p)
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"version":1,"version":2}`))
	k := &keyService{t: f}
	b, err := Seal(context.Background(), validConfig(), k)
	require.NoError(f, err)
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := DecodeConfig(data)
		if err == nil {
			require.NoError(t, c.Validate())
		}
		// A stateless unwrap never contacts AWS, even when the envelope parses.
		opened, openErr := Open(t.Context(), data, &keyService{t: t})
		if openErr != nil {
			require.Equal(t, Config{}, opened)
		} else {
			require.NoError(t, opened.Validate())
		}
	})
}

func TestConfigBoundaryValuesAndRoutingMismatch(t *testing.T) {
	c := validConfig()
	c.Sequence = 0
	c.SignModeActive = false
	c.Pairing.ClientSecret = ""
	c.APIAddress = "https://api.example.com:443/exact/path/"
	c.DBDataSource = "postgres://user:p%2Fa%3Fs%23s@db:5432/db?sslmode=verify-full"
	k := &keyService{t: t}
	b, err := Seal(t.Context(), c, k)
	require.NoError(t, err)
	got, err := Open(t.Context(), b, k)
	require.NoError(t, err)
	require.Equal(t, c, got)
	c.Sequence = ^uint64(0)
	p, err := json.Marshal(c)
	require.NoError(t, err)
	got, err = DecodeConfig(p)
	require.NoError(t, err)
	require.Equal(t, c, got)
	c.KeyARN = strings.Replace(testARN, "eu-west-2", "eu-west-1", 1)
	p, err = json.Marshal(c)
	require.NoError(t, err)
	_, err = Open(t.Context(), forge(t, p, k, 1, "cloudsign-config-blob"), k)
	require.ErrorContains(t, err, "inner and routing")
}

func TestSealRejectsInvalidUTF8(t *testing.T) {
	c := validConfig()
	c.Pairing.ClientSecret = string([]byte{0xff})
	k := &keyService{t: t}
	_, err := Seal(t.Context(), c, k)
	require.Error(t, err)
	require.Zero(t, k.wraps)
}

func TestAPIPortBoundaries(t *testing.T) {
	for _, address := range []string{"https://api.example.com", "https://api.example.com:1", "https://api.example.com:443", "https://api.example.com:65535"} {
		t.Run(address, func(t *testing.T) {
			c := validConfig()
			c.APIAddress = address
			k := &keyService{t: t}
			blob, err := Seal(t.Context(), c, k)
			require.NoError(t, err)
			got, err := Open(t.Context(), blob, k)
			require.NoError(t, err)
			require.Equal(t, c, got)
		})
	}
}

func TestDatabasePortBoundaries(t *testing.T) {
	for _, port := range []string{"1", "65535"} {
		t.Run(port, func(t *testing.T) {
			c := validConfig()
			c.DBDataSource = "postgres://user:password@db.example.com:" + port + "/db?sslmode=verify-full"
			c.TSMDBDataSource = c.DBDataSource
			k := &keyService{t: t}
			blob, err := Seal(t.Context(), c, k)
			require.NoError(t, err)
			got, err := Open(t.Context(), blob, k)
			require.NoError(t, err)
			require.Equal(t, c, got)
		})
	}
}

func TestDatabaseEscapedCredentials(t *testing.T) {
	for _, credentials := range []string{"user:p%40ss", "user%40name:p%40ss"} {
		t.Run(credentials, func(t *testing.T) {
			c := validConfig()
			c.DBDataSource = "postgres://" + credentials + "@db.example.com:5432/db?sslmode=verify-full"
			c.TSMDBDataSource = c.DBDataSource
			k := &keyService{t: t}
			blob, err := Seal(t.Context(), c, k)
			require.NoError(t, err)
			got, err := Open(t.Context(), blob, k)
			require.NoError(t, err)
			require.Equal(t, c, got)
		})
	}
}

func TestOpenRejectsNonStringBinaryFields(t *testing.T) {
	for _, field := range []string{"wrappedKey", "nonce", "ciphertext"} {
		t.Run(field, func(t *testing.T) {
			k := &keyService{t: t}
			b, err := Seal(t.Context(), validConfig(), k)
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(b, &fields))
			var value []byte
			require.NoError(t, json.Unmarshal(fields[field], &value))
			integers := make([]int, len(value))
			for i, v := range value {
				integers[i] = int(v)
			}
			fields[field], err = json.Marshal(integers)
			require.NoError(t, err)
			b, err = json.Marshal(fields)
			require.NoError(t, err)
			_, err = Open(t.Context(), b, k)
			require.Error(t, err)
			require.Zero(t, k.unwraps)
		})
	}
}

func TestDecoderSizeBoundaries(t *testing.T) {
	k := &keyService{t: t}
	blob, err := Seal(t.Context(), validConfig(), k)
	require.NoError(t, err)
	atLimit := append(bytes.Repeat([]byte{' '}, MaxBlobSize-len(blob)), blob...)
	_, err = Open(t.Context(), atLimit, k)
	require.NoError(t, err)
	k.unwraps = 0
	_, err = Open(t.Context(), append([]byte{' '}, atLimit...), k)
	require.ErrorContains(t, err, "size")
	require.Zero(t, k.unwraps)
	plaintext, err := json.Marshal(validConfig())
	require.NoError(t, err)
	atLimit = append(bytes.Repeat([]byte{' '}, MaxConfigSize-len(plaintext)), plaintext...)
	_, err = DecodeConfig(atLimit)
	require.NoError(t, err)
	_, err = DecodeConfig(append([]byte{' '}, atLimit...))
	require.ErrorContains(t, err, "size")
	_, err = Open(t.Context(), forge(t, atLimit, k, 1, "cloudsign-config-blob"), k)
	require.NoError(t, err)
	k.unwraps = 0
	_, err = Open(t.Context(), forge(t, append([]byte{' '}, atLimit...), k, 1, "cloudsign-config-blob"), k)
	require.ErrorContains(t, err, "field length")
	require.Zero(t, k.unwraps)
}

func TestOpenRejectsAuthenticUnsupportedHeader(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		purpose string
	}{{"version", 2, "cloudsign-config-blob"}, {"purpose", 1, "other-purpose"}} {
		t.Run(tc.name, func(t *testing.T) {
			k := &keyService{t: t}
			p, err := json.Marshal(validConfig())
			require.NoError(t, err)
			b := forge(t, p, k, tc.version, tc.purpose)
			var fields map[string]any
			require.NoError(t, json.Unmarshal(b, &fields))
			fields["version"] = tc.version
			fields["purpose"] = tc.purpose
			b, err = json.Marshal(fields)
			require.NoError(t, err)
			_, err = Open(t.Context(), b, k)
			require.ErrorContains(t, err, "unsupported envelope version or purpose")
			require.Zero(t, k.unwraps)
		})
	}
}

func TestOpenRefusesMalformedEnvelopeBeforeUnwrap(t *testing.T) {
	for _, tc := range []struct {
		name    string
		field   string
		value   any
		message string
	}{
		{"routing ARN", "keyArn", "not-an-arn", "routing key ARN"},
		{"empty wrapped key", "wrappedKey", []byte{}, "field length"},
		{"oversized wrapped key", "wrappedKey", make([]byte, 6145), "field length"},
		{"short nonce", "nonce", make([]byte, 11), "field length"},
		{"long nonce", "nonce", make([]byte, 13), "field length"},
		{"short ciphertext", "ciphertext", make([]byte, 15), "field length"},
		{"long ciphertext", "ciphertext", make([]byte, MaxConfigSize+17), "field length"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &keyService{t: t}
			b, err := Seal(t.Context(), validConfig(), k)
			require.NoError(t, err)
			var fields map[string]any
			require.NoError(t, json.Unmarshal(b, &fields))
			fields[tc.field] = tc.value
			b, err = json.Marshal(fields)
			require.NoError(t, err)
			_, err = Open(t.Context(), b, k)
			require.ErrorContains(t, err, tc.message)
			require.Zero(t, k.unwraps)
		})
	}
	k := &keyService{t: t}
	b, err := Seal(t.Context(), validConfig(), k)
	require.NoError(t, err)
	// encoding/json normally replaces raw invalid UTF-8 in a string. Corrupt a
	// byte inside the nonce token to prove our pre-decode encoding refusal.
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &fields))
	invalid := bytes.Replace(b, fields["nonce"], []byte{'"', 0xff, '"'}, 1)
	_, err = Open(t.Context(), invalid, k)
	require.ErrorContains(t, err, "encoding")
	require.Zero(t, k.unwraps)
	p, err := json.Marshal(validConfig())
	require.NoError(t, err)
	p = bytes.Replace(p, []byte("secret"), []byte{0xff}, 1)
	_, err = DecodeConfig(p)
	require.ErrorContains(t, err, "encoding")
}

// A function adapter supplies intentionally malformed results at the library
// boundary independently of the stricter SDK adapter.
type wrapFunc func(context.Context, string, [32]byte, map[string]string) ([]byte, error)

func (f wrapFunc) Wrap(ctx context.Context, arn string, key [32]byte, ec map[string]string) ([]byte, error) {
	return f(ctx, arn, key, ec)
}

func TestSealRefusesInvalidWrappedKeyLength(t *testing.T) {
	for _, size := range []int{0, 6145} {
		_, err := Seal(t.Context(), validConfig(), wrapFunc(func(context.Context, string, [32]byte, map[string]string) ([]byte, error) {
			return make([]byte, size), nil
		}))
		require.ErrorContains(t, err, "invalid wrapped key length")
	}
}

func TestDecodeConfigUnicodeEscapes(t *testing.T) {
	p, err := json.Marshal(validConfig())
	require.NoError(t, err)
	for _, escaped := range []string{`"sec\ud800ret"`, `"sec\udc00ret"`, `"sec\ud800\u0041ret"`} {
		invalid := bytes.Replace(p, []byte(`"secret"`), []byte(escaped), 1)
		_, err = DecodeConfig(invalid)
		require.ErrorContains(t, err, "encoding")
	}
	for _, tc := range []struct{ encoded, want string }{
		{`"\ud83d\udd10"`, "🔐"},
		{`"\ufffd"`, "�"},
		{`"\\ud800"`, `\ud800`},
	} {
		input := bytes.Replace(p, []byte(`"secret"`), []byte(tc.encoded), 1)
		c, err := DecodeConfig(input)
		require.NoError(t, err)
		require.Equal(t, tc.want, c.Pairing.ClientSecret)
	}
	input := bytes.Replace(p, []byte(`"https://api.example.com"`), []byte(`"https://api.example.com/\udc00"`), 1)
	_, err = DecodeConfig(input)
	require.ErrorContains(t, err, "encoding")
}
