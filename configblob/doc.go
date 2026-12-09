// Package configblob seals a CloudSign Nitro configuration for provisioning
// and authenticates it when opened by an enclave key unwrapper.
//
// # Version 1 wire format
//
// The blob is a UTF-8 JSON object of at most 65,536 bytes. Every field is
// required: version (integer 1), purpose ("cloudsign-config-blob"), keyArn
// (full KMS key ARN, a routing hint), wrappedKey (KMS ciphertext), nonce
// (12 bytes), and ciphertext (AES-256-GCM ciphertext followed by its 16-byte
// tag). Byte strings use JSON's standard padded base64 encoding.
// The wrapped key is 1..6,144 bytes. The plaintext is at most 32,768 bytes.
//
// Seal generates a fresh random 32-byte AES key and 12-byte nonce. KMS Encrypt
// wraps ONLY those 32 key bytes, using exactly this encryption context:
//
//	{"purpose":"cloudsign-config-blob-key"}
//
// There is no signer ID in either the envelope or encryption context. Each
// signer has its own KMS key. This context is distinct from the store's
// cloudsign-store-data-key purpose.
//
// GCM additional data is compact JSON of the following header, in precisely
// this field order, encoded by encoding/json.Marshal (including its escaping):
//
//	{"version":1,"purpose":"cloudsign-config-blob","keyArn":"ARN","wrappedKey":"BASE64"}
//
// Open reconstructs this header from decoded values, so envelope whitespace
// and member order do not affect authentication. The version, purpose, routing
// ARN and wrapped key are authenticated. Nonce and ciphertext are protected by
// GCM itself. Even another wrapping of the same AES key fails authentication.
// The routing ARN is untrusted until authentication succeeds and it exactly
// matches the ARN inside the plaintext. It must never become a boot override.
//
// The plaintext is a versioned JSON Config with these required fields:
// version, keyArn, pairing, dbDataSource, tsmDbDataSource, tsmType,
// signModeActive, apiAddress, sequence. Pairing has required fields deviceId,
// clientId, clientSecret, auth0Domain, auth0Audience. The API address replaces
// the pairing key's appBaseUrl and is preserved byte-for-byte; no rewriting,
// probing, domain fallback or environment lookup is performed here.
//
// Both JSON layers reject unknown, duplicate, case-folded, missing and null
// fields, wrong field types, invalid UTF-8, unpaired Unicode surrogate escapes,
// and all trailing bytes, including
// whitespace. Leading and internal JSON whitespace are permitted. Limits are
// checked before JSON decoding and before key unwrap. DecodeConfig applies
// the same strict plaintext contract to provisioning input. SignModeActive
// must be an explicit boolean; sequence is an explicit uint64 (zero is valid).
//
// Validation runs before Seal calls KMS and again after Open authenticates the
// plaintext. Both database URLs must be exactly the verify-full form accepted
// by the enclave store, with one explicit host and a port from 1 through 65535.
// Host lists, keyword DSNs, fragments, extra or duplicate parameters and weaker
// TLS modes are refused. The userinfo separator must be the only raw @;
// credentials containing @ must percent-encode it as %40.
// Only tsmType "legacy" is accepted;
// in-process "palisade" MPC is refused. API addresses must be absolute HTTPS
// URLs without user credentials, query or fragment and are never normalized.
// Explicit API ports above 65535 are refused; an omitted port uses HTTPS's default.
// Pairing identity, client, Auth0 hostname and audience must be present. An
// empty clientSecret is valid for a paired device; this package cannot know
// whether the device has already paired.
//
// # Admin command
//
// From the module root, build with:
//
//	CGO_ENABLED=0 go build -o cloudsignctl ./cmd/cloudsignctl
//
// The admin supplies strict plaintext JSON on stdin (no final newline), using
// their normal AWS SDK credentials. The region comes from the config key ARN.
// The command writes only the sealed blob to stdout, reports a generic error
// to stderr and exits nonzero on failure. For example, with files prepared
// and protected by the administrator:
//
//	umask 077
//	./cloudsignctl seal < config.json > config.blob
//
// Do not use the output unless the command exits successfully. The command
// does not manage files, pairing, key policy, launcher transport or deployment.
// Tests inject local key services and never use the real credential loader.
//
// # Consumer integration boundary
//
// Boot wiring is deliberately absent. The future KeyUnwrapper adapter must
// call the settled attested KMS client's Decrypt with the routing ARN, wrapped
// key and exact context, enforcing its response-key and key-policy checks.
// Open returns only the authenticated inner Config. Boot must take the key ARN
// and all settings from it, enforce region equality, populate normal defaults
// without host overrides, preserve APIAddress, warn if a paired device still
// has a clientSecret, require one for unpaired boot, enforce store sequence/key
// continuity, and fail nonzero on blob/store refusal. Sequence alone is not
// rollback protection: the store's accepted replay limits still apply.
//
// Launcher fetching and any device-fingerprint announcement belong to the
// consuming application. This package imports no attested client or store.
//
// Key/plaintext buffers are cleared on return where practical. Go strings,
// crypto implementations and value copies prevent a guaranteed memory wipe.
package configblob
