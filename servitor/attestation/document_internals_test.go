package attestation

// document_internals_test.go — white-box tests for the internal CBOR helpers,
// isDebugMode, extractAttestationDocument, parseCBORByteString, and
// the CBOR encoding helpers in document.go (nsm.go).
//
// These tests live in package attestation (not attestation_test) so they can
// call unexported functions directly.

import (
	"bytes"
	"testing"
)

// ─── cborUint ─────────────────────────────────────────────────────────────────

func TestCborUint_SmallValues(t *testing.T) {
	// Values 0-23 fit in a single byte (additional info in low 5 bits).
	cases := []struct {
		n    uint64
		want byte
	}{
		{0, 0x00},
		{1, 0x01},
		{23, 0x17},
	}
	for _, tc := range cases {
		got := cborUint(0, tc.n) // major 0 = unsigned int
		if len(got) != 1 {
			t.Errorf("cborUint(0, %d): want 1 byte, got %d", tc.n, len(got))
			continue
		}
		if got[0] != tc.want {
			t.Errorf("cborUint(0, %d): got 0x%02x, want 0x%02x", tc.n, got[0], tc.want)
		}
	}
}

func TestCborUint_OneByte(t *testing.T) {
	// Values 24-255 use 1-byte length (additional info 24).
	got := cborUint(0, 24)
	if len(got) != 2 {
		t.Fatalf("cborUint(0, 24): want 2 bytes, got %d", len(got))
	}
	if got[0] != 0x18 || got[1] != 24 {
		t.Errorf("cborUint(0, 24): got %v, want [0x18 0x18]", got)
	}

	got = cborUint(0, 255)
	if len(got) != 2 || got[0] != 0x18 || got[1] != 0xff {
		t.Errorf("cborUint(0, 255): got %v", got)
	}
}

func TestCborUint_TwoBytes(t *testing.T) {
	// Values 256-65535 use 2-byte length (additional info 25).
	got := cborUint(0, 256)
	if len(got) != 3 {
		t.Fatalf("cborUint(0, 256): want 3 bytes, got %d", len(got))
	}
	if got[0] != 0x19 || got[1] != 0x01 || got[2] != 0x00 {
		t.Errorf("cborUint(0, 256): got %v", got)
	}

	got = cborUint(0, 0xffff)
	if len(got) != 3 || got[0] != 0x19 {
		t.Errorf("cborUint(0, 0xffff): got %v", got)
	}
}

func TestCborUint_FourBytes(t *testing.T) {
	// Values 65536-4294967295 use 4-byte length (additional info 26).
	got := cborUint(0, 65536)
	if len(got) != 5 {
		t.Fatalf("cborUint(0, 65536): want 5 bytes, got %d", len(got))
	}
	if got[0] != 0x1a {
		t.Errorf("cborUint(0, 65536): got first byte 0x%02x, want 0x1a", got[0])
	}
}

func TestCborUint_EightBytes(t *testing.T) {
	// Values > 4294967295 use 8-byte length (additional info 27).
	got := cborUint(0, 0x1_0000_0000)
	if len(got) != 9 {
		t.Fatalf("cborUint(0, 2^32): want 9 bytes, got %d", len(got))
	}
	if got[0] != 0x1b {
		t.Errorf("cborUint(0, 2^32): got first byte 0x%02x, want 0x1b", got[0])
	}
}

func TestCborUint_MajorTypePropagation(t *testing.T) {
	// Major type 2 (byte string) shifts into the high 3 bits.
	got := cborUint(2, 5)
	if got[0] != 0x45 {
		t.Errorf("cborUint(2, 5): got 0x%02x, want 0x45", got[0])
	}

	// Major type 3 (text string).
	got = cborUint(3, 5)
	if got[0] != 0x65 {
		t.Errorf("cborUint(3, 5): got 0x%02x, want 0x65", got[0])
	}
}

// ─── cborText / cborBytes ──────────────────────────────────────────────────────

func TestCborText_EmptyString(t *testing.T) {
	got := cborText("")
	// CBOR text("") = 0x60
	if len(got) != 1 || got[0] != 0x60 {
		t.Errorf("cborText(''): got %v, want [0x60]", got)
	}
}

func TestCborText_ShortString(t *testing.T) {
	got := cborText("hi")
	// 0x62 = major 3, length 2; then 'h','i'
	if got[0] != 0x62 || string(got[1:]) != "hi" {
		t.Errorf("cborText('hi'): got %v", got)
	}
}

func TestCborBytes_EmptySlice(t *testing.T) {
	got := cborBytes(nil)
	// CBOR bstr("") = 0x40
	if len(got) != 1 || got[0] != 0x40 {
		t.Errorf("cborBytes(nil): got %v, want [0x40]", got)
	}
}

func TestCborBytes_NonEmpty(t *testing.T) {
	payload := []byte{0xde, 0xad}
	got := cborBytes(payload)
	// 0x42 = major 2, length 2; then 0xde,0xad
	if len(got) != 3 || got[0] != 0x42 {
		t.Errorf("cborBytes: got %v", got)
	}
	if !bytes.Equal(got[1:], payload) {
		t.Errorf("cborBytes: payload mismatch got %v", got[1:])
	}
}

// ─── cborTextKeyMap / cborTextKeyBytesMap ─────────────────────────────────────

func TestCborTextKeyMap_SingleEntry(t *testing.T) {
	m := map[string][]byte{"key": {0x01, 0x02}}
	got := cborTextKeyMap(m)
	// Must start with 0xa1 (map of 1 item).
	if got[0] != 0xa1 {
		t.Errorf("cborTextKeyMap single: first byte 0x%02x, want 0xa1", got[0])
	}
}

func TestCborTextKeyBytesMap_SingleEntry(t *testing.T) {
	inner := []byte{0xff, 0xfe}
	m := map[string][]byte{"Attestation": inner}
	got := cborTextKeyBytesMap(m)
	if got[0] != 0xa1 {
		t.Errorf("cborTextKeyBytesMap: first byte 0x%02x, want 0xa1", got[0])
	}
}

// ─── indexOfSubslice / containsSubslice ───────────────────────────────────────

func TestIndexOfSubslice_Found(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	needle := []byte{0x03, 0x04}
	idx := indexOfSubslice(data, needle)
	if idx != 2 {
		t.Errorf("indexOfSubslice: got %d, want 2", idx)
	}
}

func TestIndexOfSubslice_NotFound(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03}
	needle := []byte{0x04, 0x05}
	idx := indexOfSubslice(data, needle)
	if idx != -1 {
		t.Errorf("indexOfSubslice not found: got %d, want -1", idx)
	}
}

func TestIndexOfSubslice_EmptyNeedle(t *testing.T) {
	data := []byte{0x01, 0x02}
	idx := indexOfSubslice(data, []byte{})
	if idx != 0 {
		t.Errorf("indexOfSubslice empty needle: got %d, want 0", idx)
	}
}

func TestIndexOfSubslice_NeedleLongerThanData(t *testing.T) {
	data := []byte{0x01}
	needle := []byte{0x01, 0x02}
	idx := indexOfSubslice(data, needle)
	if idx != -1 {
		t.Errorf("indexOfSubslice needle longer: got %d, want -1", idx)
	}
}

func TestContainsSubslice_True(t *testing.T) {
	data := []byte{0xaa, 0xbb, 0xcc}
	if !containsSubslice(data, []byte{0xbb, 0xcc}) {
		t.Error("containsSubslice: expected true")
	}
}

func TestContainsSubslice_False(t *testing.T) {
	data := []byte{0xaa, 0xbb}
	if containsSubslice(data, []byte{0xcc}) {
		t.Error("containsSubslice: expected false")
	}
}

// ─── isDebugMode ──────────────────────────────────────────────────────────────

func TestIsDebugMode_ProductionFlagPresent(t *testing.T) {
	// Build a minimal response that contains the is_production_mode = true needle.
	needle := append(cborText("is_production_mode"), 0xf5)
	resp := append([]byte{0x00, 0x01}, needle...)

	if isDebugMode(resp) {
		t.Error("isDebugMode: expected false (production mode set)")
	}
}

func TestIsDebugMode_FlagAbsent(t *testing.T) {
	// Response with no is_production_mode field — should be treated as debug.
	resp := []byte{0x01, 0x02, 0x03}
	if !isDebugMode(resp) {
		t.Error("isDebugMode: expected true (field absent)")
	}
}

func TestIsDebugMode_FlagFalse(t *testing.T) {
	// is_production_mode = false (CBOR false = 0xf4, not 0xf5).
	needle := append(cborText("is_production_mode"), 0xf4)
	resp := append([]byte{0x00}, needle...)
	if !isDebugMode(resp) {
		t.Error("isDebugMode: expected true when flag is false")
	}
}

func TestIsDebugMode_EmptyResponse(t *testing.T) {
	if !isDebugMode([]byte{}) {
		t.Error("isDebugMode: expected true for empty response")
	}
}

// ─── parseCBORByteString ──────────────────────────────────────────────────────

func TestParseCBORByteString_EmptyInput(t *testing.T) {
	_, _, err := parseCBORByteString([]byte{})
	if err == nil {
		t.Fatal("parseCBORByteString: expected error on empty input")
	}
}

func TestParseCBORByteString_WrongMajor(t *testing.T) {
	// major type 3 (text) instead of 2 (bytes)
	data := []byte{0x61, 'a'} // text("a")
	_, _, err := parseCBORByteString(data)
	if err == nil {
		t.Fatal("parseCBORByteString: expected error for wrong major type")
	}
}

func TestParseCBORByteString_InlineLength(t *testing.T) {
	// 3-byte payload encoded inline (addInfo <= 23)
	payload := []byte{0x11, 0x22, 0x33}
	encoded := append([]byte{0x43}, payload...) // 0x43 = major 2, length 3
	got, consumed, err := parseCBORByteString(encoded)
	if err != nil {
		t.Fatalf("parseCBORByteString inline: unexpected error: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("parseCBORByteString inline: got %v, want %v", got, payload)
	}
	if consumed != 4 {
		t.Errorf("parseCBORByteString inline: consumed %d, want 4", consumed)
	}
}

func TestParseCBORByteString_OneByteLengthTruncated(t *testing.T) {
	// addInfo=24 but no length byte follows
	data := []byte{0x58} // major 2, addInfo 24, missing length byte
	_, _, err := parseCBORByteString(data)
	if err == nil {
		t.Fatal("parseCBORByteString: expected error for truncated 1-byte length")
	}
}

func TestParseCBORByteString_OneByteLengthValid(t *testing.T) {
	// addInfo=24 with 1-byte length
	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = byte(i)
	}
	header := []byte{0x58, 100} // major 2, addInfo 24, length=100
	encoded := append(header, payload...)
	got, consumed, err := parseCBORByteString(encoded)
	if err != nil {
		t.Fatalf("parseCBORByteString 1-byte length: unexpected error: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Error("parseCBORByteString 1-byte length: payload mismatch")
	}
	if consumed != 102 {
		t.Errorf("parseCBORByteString 1-byte length: consumed %d, want 102", consumed)
	}
}

func TestParseCBORByteString_TwoByteLengthTruncated(t *testing.T) {
	// addInfo=25 but only 1 byte of 2-byte length present
	data := []byte{0x59, 0x01} // truncated
	_, _, err := parseCBORByteString(data)
	if err == nil {
		t.Fatal("parseCBORByteString: expected error for truncated 2-byte length")
	}
}

func TestParseCBORByteString_TwoByteLengthValid(t *testing.T) {
	payload := make([]byte, 300)
	// 0x59 = major 2, addInfo 25; then big-endian 2-byte length 300 = 0x012c
	header := []byte{0x59, 0x01, 0x2c}
	encoded := append(header, payload...)
	got, consumed, err := parseCBORByteString(encoded)
	if err != nil {
		t.Fatalf("parseCBORByteString 2-byte length: unexpected error: %v", err)
	}
	if len(got) != 300 {
		t.Errorf("parseCBORByteString 2-byte length: got %d bytes, want 300", len(got))
	}
	if consumed != 303 {
		t.Errorf("parseCBORByteString 2-byte length: consumed %d, want 303", consumed)
	}
}

func TestParseCBORByteString_FourByteLengthTruncated(t *testing.T) {
	// addInfo=26 but only 2 bytes of 4-byte length present
	data := []byte{0x5a, 0x00, 0x01} // truncated
	_, _, err := parseCBORByteString(data)
	if err == nil {
		t.Fatal("parseCBORByteString: expected error for truncated 4-byte length")
	}
}

func TestParseCBORByteString_FourByteLengthValid(t *testing.T) {
	payload := []byte{0xca, 0xfe}
	// 0x5a = major 2, addInfo 26; then 4-byte length 2 = 0x00000002
	header := []byte{0x5a, 0x00, 0x00, 0x00, 0x02}
	encoded := append(header, payload...)
	got, consumed, err := parseCBORByteString(encoded)
	if err != nil {
		t.Fatalf("parseCBORByteString 4-byte length: unexpected error: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Error("parseCBORByteString 4-byte length: payload mismatch")
	}
	if consumed != 7 {
		t.Errorf("parseCBORByteString 4-byte length: consumed %d, want 7", consumed)
	}
}

func TestParseCBORByteString_UnsupportedAdditionalInfo(t *testing.T) {
	// addInfo=31 (indefinite length) is not supported.
	data := []byte{0x5f}
	_, _, err := parseCBORByteString(data)
	if err == nil {
		t.Fatal("parseCBORByteString: expected error for unsupported additional info 31")
	}
}

func TestParseCBORByteString_LengthExceedsData(t *testing.T) {
	// Header says 10 bytes but only 3 follow.
	data := []byte{0x4a, 0x01, 0x02, 0x03} // major 2, length 10, only 3 bytes
	_, _, err := parseCBORByteString(data)
	if err == nil {
		t.Fatal("parseCBORByteString: expected error when length exceeds data")
	}
}

// ─── extractAttestationDocument ───────────────────────────────────────────────

func TestExtractAttestationDocument_MissingDocumentField(t *testing.T) {
	// Response has no "document" key.
	resp := []byte{0xa1, 0x61, 'x', 0x41, 0xff} // {"x": <1 byte>}
	_, err := extractAttestationDocument(resp)
	if err == nil {
		t.Fatal("extractAttestationDocument: expected error for missing document field")
	}
}

func TestExtractAttestationDocument_TruncatedAfterKey(t *testing.T) {
	// Response contains the "document" key but nothing after it.
	docKey := cborText("document")
	resp := docKey // key only, no value
	_, err := extractAttestationDocument(resp)
	if err == nil {
		t.Fatal("extractAttestationDocument: expected error when truncated after key")
	}
}

func TestExtractAttestationDocument_InvalidByteStringAfterKey(t *testing.T) {
	// "document" key is present but followed by a non-byte-string CBOR item.
	docKey := cborText("document")
	// Follow the key with a CBOR text string (major 3) instead of byte string (major 2).
	resp := append(docKey, cborText("oops")...)
	_, err := extractAttestationDocument(resp)
	if err == nil {
		t.Fatal("extractAttestationDocument: expected error for non-bytestring value")
	}
}

func TestExtractAttestationDocument_ValidDocument(t *testing.T) {
	// Build a minimal but valid NSM-like response containing a "document" bstr.
	payload := []byte{0xde, 0xad, 0xbe, 0xef}
	docKey := cborText("document")
	docVal := cborBytes(payload)
	resp := append(docKey, docVal...)

	got, err := extractAttestationDocument(resp)
	if err != nil {
		t.Fatalf("extractAttestationDocument valid: unexpected error: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("extractAttestationDocument valid: got %v, want %v", got, payload)
	}
}

// ─── encodeNSMAttestationRequest ─────────────────────────────────────────────

func TestEncodeNSMAttestationRequest_ContainsNonce(t *testing.T) {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	encoded, err := encodeNSMAttestationRequest(nonce)
	if err != nil {
		t.Fatalf("encodeNSMAttestationRequest: unexpected error: %v", err)
	}
	if len(encoded) == 0 {
		t.Fatal("encodeNSMAttestationRequest: empty output")
	}
	// The NSM API requires the nonce to be in the "nonce" field for replay
	// prevention. The verifier checks doc.Nonce; placing it in "user_data"
	// would populate doc.UserData instead and silently break replay protection.
	nonceKey := cborText("nonce")
	if !containsSubslice(encoded, nonceKey) {
		t.Error("encodeNSMAttestationRequest: missing 'nonce' key in output")
	}
	// "user_data" must NOT be present — placing the nonce there was the bug.
	userDataKey := cborText("user_data")
	if containsSubslice(encoded, userDataKey) {
		t.Error("encodeNSMAttestationRequest: 'user_data' key must not be used for replay nonce")
	}
	// The encoded map should contain the "Attestation" key.
	attestKey := cborText("Attestation")
	if !containsSubslice(encoded, attestKey) {
		t.Error("encodeNSMAttestationRequest: missing 'Attestation' key in output")
	}
	// The nonce bytes should appear somewhere in the output.
	if !containsSubslice(encoded, nonce) {
		t.Error("encodeNSMAttestationRequest: nonce not found in output")
	}
}

func TestEncodeNSMAttestationRequest_ZeroNonce(t *testing.T) {
	nonce := make([]byte, 32)
	encoded, err := encodeNSMAttestationRequest(nonce)
	if err != nil {
		t.Fatalf("encodeNSMAttestationRequest zero nonce: unexpected error: %v", err)
	}
	if len(encoded) == 0 {
		t.Fatal("encodeNSMAttestationRequest zero nonce: empty output")
	}
}

// ─── NewNSMClient ─────────────────────────────────────────────────────────────

func TestNewNSMClient_ReturnsNonNil(t *testing.T) {
	c := NewNSMClient()
	if c == nil {
		t.Fatal("NewNSMClient: returned nil")
	}
}

func TestNSMClient_WrongNonceLength(t *testing.T) {
	c := NewNSMClient()
	// nsmClient.GetAttestationDocument validates nonce length before the ioctl.
	_, err := c.GetAttestationDocument(nil, []byte("short")) //nolint:staticcheck
	if err == nil {
		t.Fatal("nsmClient.GetAttestationDocument: expected ErrNonceLength")
	}
}
