package attestation

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrNonceLength is returned when the nonce is not exactly 32 bytes.
var ErrNonceLength = errors.New("attestation nonce must be exactly 32 bytes")

// nsmPath is the Linux device file for the Nitro Secure Module.
const nsmPath = "/dev/nsm"

// nsmIoctlNumber is the ioctl request number for NSM_REQUEST_ATTESTATION.
// Value from the AWS Nitro Enclaves SDK (nsm-api crate, C header nsm.h).
const nsmIoctlNumber = 0xC0408000

// nsmRequest is the ioctl request structure for NSM_REQUEST_ATTESTATION.
// Mirrors the C struct nsm_raw_request from the Nitro Enclaves SDK.
// Fields are in the order expected by the kernel driver.
type nsmRequest struct {
	request  [0x1000]byte // CBOR-encoded request
	response [0x3000]byte // CBOR-encoded response (written by kernel)
	reqLen   uint32
	respLen  uint32
}

// nsmClient is the production NSMClient that calls the /dev/nsm ioctl.
type nsmClient struct{}

// NewNSMClient returns the production NSMClient that calls /dev/nsm.
func NewNSMClient() NSMClient {
	return &nsmClient{}
}

// GetAttestationDocument calls the /dev/nsm ioctl to obtain an attestation
// document with the provided nonce embedded.
//
// The returned bytes are the raw CBOR COSE_Sign1 structure as produced by the
// AWS Nitro Enclave Kernel Module. The caller is responsible for parsing PCR
// fields and verifying the AWS root CA chain.
func (c *nsmClient) GetAttestationDocument(ctx context.Context, nonce []byte) ([]byte, error) {
	if len(nonce) != 32 {
		return nil, ErrNonceLength
	}

	// Build a minimal CBOR-encoded NSM request:
	//   { "Attestation": { "nonce": nonce } }
	// We encode manually to avoid pulling in a CBOR dependency at this layer.
	req, err := encodeNSMAttestationRequest(nonce)
	if err != nil {
		return nil, fmt.Errorf("nsm: encode request: %w", err)
	}

	fd, err := unix.Open(nsmPath, unix.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("nsm: open %s: %w", nsmPath, err)
	}
	defer func() { _ = unix.Close(fd) }()

	var raw nsmRequest
	copy(raw.request[:], req)
	raw.reqLen = uint32(len(req))
	raw.respLen = uint32(len(raw.response))

	if _, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		nsmIoctlNumber,
		uintptr(unsafe.Pointer(&raw)),
	); errno != 0 {
		return nil, fmt.Errorf("nsm: ioctl: %w", errno)
	}

	respBytes := raw.response[:raw.respLen]

	// Check the is_production_mode flag in the response. If the enclave is
	// running in debug mode we must refuse to return the document (FR-011).
	if isDebugMode(respBytes) {
		return nil, ErrEnclaveDebugMode
	}

	// Extract the attestation document field from the NSM response envelope.
	doc, err := extractAttestationDocument(respBytes)
	if err != nil {
		return nil, fmt.Errorf("nsm: extract document: %w", err)
	}
	return doc, nil
}

// encodeNSMAttestationRequest produces the minimal CBOR map for:
//
//	{ "Attestation": { "nonce": nonce } }   (text-key CBOR map; matches NSM wire format)
//
// The NSM API has separate nonce, user_data, and public_key fields. The nonce
// field is the one used for replay prevention and is checked by verifiers via
// doc.Nonce. Placing it in user_data would populate doc.UserData instead and
// silently break all replay-attack protection.
//
// This is intentionally hand-rolled to avoid a CBOR library dependency in the
// lowest layer of the attestation stack.
func encodeNSMAttestationRequest(nonce []byte) ([]byte, error) {
	// CBOR encoding for { "Attestation": { "nonce": nonce } }
	// Using text-key CBOR map format expected by the NSM kernel driver.
	// Structure: map(1) { text("Attestation"): map(1) { text("nonce"): bstr(nonce) } }
	inner := cborTextKeyMap(map[string][]byte{
		"nonce": nonce,
	})
	outer := cborTextKeyBytesMap(map[string][]byte{
		"Attestation": inner,
	})
	return outer, nil
}

// cborTextKeyMap encodes map<string, bytes> as CBOR { text: bytes }.
func cborTextKeyMap(m map[string][]byte) []byte {
	buf := make([]byte, 0, 64)
	// map header — use cborUint (major type 5) so lengths ≥ 24 are correctly
	// encoded as multi-byte CBOR rather than being silently truncated by the
	// 0xa0|len single-byte form which only covers values 0–23.
	buf = append(buf, cborUint(5, uint64(len(m)))...)
	for k, v := range m {
		buf = append(buf, cborText(k)...)
		buf = append(buf, cborBytes(v)...)
	}
	return buf
}

// cborTextKeyBytesMap encodes map<string, bytes> as CBOR { text: bytes }.
func cborTextKeyBytesMap(m map[string][]byte) []byte {
	buf := make([]byte, 0, 128)
	// map header — use cborUint (major type 5) so lengths ≥ 24 are correctly
	// encoded as multi-byte CBOR rather than being silently truncated by the
	// 0xa0|len single-byte form which only covers values 0–23.
	buf = append(buf, cborUint(5, uint64(len(m)))...)
	for k, v := range m {
		buf = append(buf, cborText(k)...)
		buf = append(buf, cborBytes(v)...)
	}
	return buf
}

// cborText encodes a Go string as a CBOR text string (major type 3).
func cborText(s string) []byte {
	b := cborUint(3, uint64(len(s)))
	return append(b, []byte(s)...)
}

// cborBytes encodes a Go []byte as a CBOR byte string (major type 2).
func cborBytes(data []byte) []byte {
	b := cborUint(2, uint64(len(data)))
	return append(b, data...)
}

// cborUint encodes an unsigned integer with the given major type.
func cborUint(major byte, n uint64) []byte {
	switch {
	case n <= 23:
		return []byte{(major << 5) | byte(n)}
	case n <= 0xff:
		return []byte{(major << 5) | 24, byte(n)}
	case n <= 0xffff:
		return []byte{(major << 5) | 25, byte(n >> 8), byte(n)}
	case n <= 0xffffffff:
		return []byte{(major << 5) | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		return []byte{(major << 5) | 27,
			byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32),
			byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// isDebugMode parses the NSM response CBOR and returns true when the
// is_production_mode field is false or absent. This is a conservative parser:
// if we cannot determine the production flag, we treat the enclave as debug.
//
// The NSM response envelope is a CBOR map with an "Attestation" key whose
// value is another map containing "document" (the COSE_Sign1 bytes) and
// "is_production_mode" (a boolean).
func isDebugMode(resp []byte) bool {
	// Minimal parse: scan for the text "is_production_mode" followed by
	// the CBOR true value (0xf5). This avoids a full CBOR decoder dependency.
	needle := append(cborText("is_production_mode"), 0xf5)
	if !containsSubslice(resp, needle) {
		// Field absent or false — treat as debug (fail closed).
		return true
	}
	return false
}

// extractAttestationDocument locates the "document" byte string within the
// NSM response CBOR envelope and returns its raw bytes.
//
// The NSM response is structured as:
//
//	{ "Attestation": { "document": <COSE_Sign1 bytes>, ... } }
//
// This parser finds the "document" text key and reads the following byte string.
func extractAttestationDocument(resp []byte) ([]byte, error) {
	// Locate the "document" key in the CBOR response.
	// We look for the CBOR text("document") marker then parse the following
	// byte string to extract the raw attestation document bytes.
	docKey := cborText("document")

	idx := indexOfSubslice(resp, docKey)
	if idx < 0 {
		return nil, errors.New("nsm response missing 'document' field")
	}

	// After the key, the next CBOR item is the byte string value.
	valueStart := idx + len(docKey)
	if valueStart >= len(resp) {
		return nil, errors.New("nsm response truncated after 'document' key")
	}

	doc, _, err := parseCBORByteString(resp[valueStart:])
	if err != nil {
		return nil, fmt.Errorf("nsm: parse document byte string: %w", err)
	}
	return doc, nil
}

// parseCBORByteString parses a CBOR byte string (major type 2) from the start
// of data. Returns the bytes and the number of bytes consumed.
func parseCBORByteString(data []byte) ([]byte, int, error) {
	if len(data) == 0 {
		return nil, 0, errors.New("empty input")
	}
	major := data[0] >> 5
	if major != 2 {
		return nil, 0, fmt.Errorf("expected CBOR byte string (major 2), got major %d", major)
	}
	addInfo := data[0] & 0x1f
	var length uint64
	var headerLen int
	switch {
	case addInfo <= 23:
		length = uint64(addInfo)
		headerLen = 1
	case addInfo == 24:
		if len(data) < 2 {
			return nil, 0, errors.New("truncated 1-byte length")
		}
		length = uint64(data[1])
		headerLen = 2
	case addInfo == 25:
		if len(data) < 3 {
			return nil, 0, errors.New("truncated 2-byte length")
		}
		length = uint64(data[1])<<8 | uint64(data[2])
		headerLen = 3
	case addInfo == 26:
		if len(data) < 5 {
			return nil, 0, errors.New("truncated 4-byte length")
		}
		length = uint64(data[1])<<24 | uint64(data[2])<<16 | uint64(data[3])<<8 | uint64(data[4])
		headerLen = 5
	default:
		return nil, 0, fmt.Errorf("unsupported CBOR additional info %d", addInfo)
	}
	end := headerLen + int(length)
	if end > len(data) {
		return nil, 0, fmt.Errorf("byte string length %d exceeds available data %d", length, len(data)-headerLen)
	}
	result := make([]byte, length)
	copy(result, data[headerLen:end])
	return result, end, nil
}

func containsSubslice(data, needle []byte) bool {
	return indexOfSubslice(data, needle) >= 0
}

func indexOfSubslice(data, needle []byte) int {
	if len(needle) == 0 {
		return 0
	}
	for i := 0; i <= len(data)-len(needle); i++ {
		if string(data[i:i+len(needle)]) == string(needle) {
			return i
		}
	}
	return -1
}
