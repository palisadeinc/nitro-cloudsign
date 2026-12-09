package configblob

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	purpose = "cloudsign-config-blob"
	// KeyPurpose is the fixed KMS encryption-context purpose for the blob key.
	KeyPurpose        = "cloudsign-config-blob-key"
	maxWrappedKeySize = 6144
	nonceSize         = 12
	tagSize           = 16
)

// KeyWrapper wraps only a fresh 32-byte AES key with the admin's kms:Encrypt
// permission. Implementations must check the response key ARN matches keyARN.
type KeyWrapper interface {
	Wrap(ctx context.Context, keyARN string, key [32]byte, encryptionContext map[string]string) ([]byte, error)
}

// KeyUnwrapper releases exactly 32 bytes. The enclave implementation must use
// attested Decrypt, verify the returned key ARN and enforce the key-policy
// self-test. keyARN is an UNAUTHENTICATED routing hint until Open succeeds.
// This package deliberately has no dependency on the changing attested client.
type KeyUnwrapper interface {
	Unwrap(ctx context.Context, keyARN string, wrappedKey []byte, encryptionContext map[string]string) ([32]byte, error)
}

type header struct {
	Version    int    `json:"version"`
	Purpose    string `json:"purpose"`
	KeyARN     string `json:"keyArn"`
	WrappedKey []byte `json:"wrappedKey"`
}

type envelope struct {
	header
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func keyContext() map[string]string { return map[string]string{"purpose": KeyPurpose} }

// Seal validates and seals the complete config with a fresh AES-256-GCM key
// and nonce. No config plaintext goes to the key wrapper.
func Seal(ctx context.Context, c Config, wrapper KeyWrapper) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(c)
	if err != nil {
		return nil, errors.New("configblob: cannot encode config")
	}
	defer clear(plaintext)
	if len(plaintext) > MaxConfigSize {
		return nil, errors.New("configblob: config exceeds size limit")
	}
	// The typed API must obey the same encoding contract as the JSON API.
	if _, err = DecodeConfig(plaintext); err != nil {
		return nil, err
	}
	if wrapper == nil {
		return nil, errors.New("configblob: key wrapper is required")
	}
	var key [32]byte
	defer clear(key[:])
	if _, err = rand.Read(key[:]); err != nil {
		return nil, fmt.Errorf("configblob: generate key: %w", err)
	}
	wrapped, err := wrapper.Wrap(ctx, c.KeyARN, key, keyContext())
	if err != nil {
		return nil, fmt.Errorf("configblob: wrap key: %w", err)
	}
	if len(wrapped) == 0 || len(wrapped) > maxWrappedKeySize {
		return nil, errors.New("configblob: invalid wrapped key length")
	}
	e := envelope{header: header{Version: Version, Purpose: purpose, KeyARN: c.KeyARN, WrappedKey: wrapped}, Nonce: make([]byte, nonceSize)}
	if _, err = rand.Read(e.Nonce); err != nil {
		return nil, fmt.Errorf("configblob: generate nonce: %w", err)
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	aad, err := json.Marshal(e.header)
	if err != nil {
		return nil, errors.New("configblob: cannot encode header")
	}
	e.Ciphertext = aead.Seal(nil, e.Nonce, plaintext, aad)
	blob, err := json.Marshal(e)
	if err != nil {
		return nil, errors.New("configblob: cannot encode envelope")
	}
	if len(blob) > MaxBlobSize {
		return nil, errors.New("configblob: blob exceeds size limit")
	}
	return blob, nil
}

// Open authenticates the envelope and strictly validates the decrypted config.
// On any error it returns a zero Config. Callers must use only the returned
// config for boot; it cannot establish rollback freshness or persisted pairing.
func Open(ctx context.Context, blob []byte, unwrapper KeyUnwrapper) (Config, error) {
	var e envelope
	fields, err := decodeObject(blob, MaxBlobSize, &e, []string{"version", "purpose", "keyArn", "wrappedKey", "nonce", "ciphertext"})
	if err != nil {
		return Config{}, err
	}
	for _, name := range []string{"wrappedKey", "nonce", "ciphertext"} {
		raw := fields[name]
		if len(raw) == 0 || raw[0] != '"' {
			return Config{}, errors.New("configblob: binary fields must be base64 JSON strings")
		}
	}
	if e.Version != Version || e.Purpose != purpose {
		return Config{}, errors.New("configblob: unsupported envelope version or purpose")
	}
	if !keyARNPattern.MatchString(e.KeyARN) {
		return Config{}, errors.New("configblob: invalid routing key ARN")
	}
	if len(e.WrappedKey) == 0 || len(e.WrappedKey) > maxWrappedKeySize || len(e.Nonce) != nonceSize || len(e.Ciphertext) < tagSize || len(e.Ciphertext) > MaxConfigSize+tagSize {
		return Config{}, errors.New("configblob: invalid envelope field length")
	}
	if unwrapper == nil {
		return Config{}, errors.New("configblob: key unwrapper is required")
	}
	key, err := unwrapper.Unwrap(ctx, e.KeyARN, e.WrappedKey, keyContext())
	defer clear(key[:])
	if err != nil {
		return Config{}, fmt.Errorf("configblob: unwrap key: %w", err)
	}
	aead, err := newAEAD(key)
	if err != nil {
		return Config{}, err
	}
	aad, err := json.Marshal(e.header)
	if err != nil {
		return Config{}, errors.New("configblob: cannot encode header")
	}
	plaintext, err := aead.Open(nil, e.Nonce, e.Ciphertext, aad)
	if err != nil {
		return Config{}, errors.New("configblob: authentication failed")
	}
	defer clear(plaintext)
	c, err := DecodeConfig(plaintext)
	if err != nil {
		return Config{}, err
	}
	if c.KeyARN != e.KeyARN {
		return Config{}, errors.New("configblob: inner and routing key ARNs differ")
	}
	return c, nil
}

func newAEAD(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
