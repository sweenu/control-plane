package cwt

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

var testSeed = []byte("ed25519_test_seed_0123456789abcd") // 32 bytes
var testEdKey = Key{Type: KeyTypeEd25519, Bytes: testSeed, ID: "ed-key-id"}

// decodeCOSESign1 unwraps CWT tag 61 → COSE_Sign1 tag 18 → returns the
// 4-element array.
func decodeCOSESign1(t *testing.T, token string) []cbor.RawMessage {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token is not valid base64url: %v", err)
	}

	var cwtTag cbor.Tag
	if err := cbor.Unmarshal(raw, &cwtTag); err != nil {
		t.Fatalf("unmarshal CWT tag: %v", err)
	}
	if cwtTag.Number != 61 {
		t.Fatalf("expected CWT tag 61, got %d", cwtTag.Number)
	}

	innerBytes, _ := cbor.Marshal(cwtTag.Content)
	var sign1Tag cbor.Tag
	if err := cbor.Unmarshal(innerBytes, &sign1Tag); err != nil {
		t.Fatalf("unmarshal COSE_Sign1 tag: %v", err)
	}
	if sign1Tag.Number != 18 {
		t.Fatalf("expected COSE_Sign1 tag 18, got %d", sign1Tag.Number)
	}

	arrayBytes, _ := cbor.Marshal(sign1Tag.Content)
	var arr []cbor.RawMessage
	if err := cbor.Unmarshal(arrayBytes, &arr); err != nil {
		t.Fatalf("unmarshal COSE_Sign1 array: %v", err)
	}
	if len(arr) != 4 {
		t.Fatalf("expected 4-element COSE_Sign1, got %d", len(arr))
	}
	return arr
}

func TestGenerateDocToken_Ed25519_ProtectedHeaders(t *testing.T) {
	token, err := GenerateDocToken(testEdKey, testIssuer, "doc123", "user1", "https://relay.example.com", "full", 3600)
	if err != nil {
		t.Fatal(err)
	}

	arr := decodeCOSESign1(t, token)

	var protectedBytes []byte
	if err := cbor.Unmarshal(arr[0], &protectedBytes); err != nil {
		t.Fatalf("decode protected headers bstr: %v", err)
	}
	var headers map[int]cbor.RawMessage
	if err := cbor.Unmarshal(protectedBytes, &headers); err != nil {
		t.Fatalf("decode protected headers map: %v", err)
	}

	var alg int
	if err := cbor.Unmarshal(headers[1], &alg); err != nil {
		t.Fatal(err)
	}
	if alg != -8 {
		t.Fatalf("expected algorithm -8 (EdDSA), got %d", alg)
	}

	var kid []byte
	if err := cbor.Unmarshal(headers[4], &kid); err != nil {
		t.Fatal(err)
	}
	if string(kid) != testEdKey.ID {
		t.Fatalf("expected key_id %q, got %q", testEdKey.ID, string(kid))
	}
}

// TestGenerateDocToken_Ed25519_SignatureVerifies reconstructs the COSE
// Sig_structure exactly as a verifier (relay-server via the coset crate)
// does — from the protected-header bytes and payload bytes embedded in the
// token — and checks the Ed25519 signature against the derived public key.
func TestGenerateDocToken_Ed25519_SignatureVerifies(t *testing.T) {
	token, err := GenerateDocToken(testEdKey, testIssuer, "doc123", "user1", "https://relay.example.com", "full", 3600)
	if err != nil {
		t.Fatal(err)
	}

	arr := decodeCOSESign1(t, token)

	var protectedBytes, payload, signature []byte
	if err := cbor.Unmarshal(arr[0], &protectedBytes); err != nil {
		t.Fatal(err)
	}
	if err := cbor.Unmarshal(arr[2], &payload); err != nil {
		t.Fatal(err)
	}
	if err := cbor.Unmarshal(arr[3], &signature); err != nil {
		t.Fatal(err)
	}
	if len(signature) != ed25519.SignatureSize {
		t.Fatalf("expected %d-byte signature, got %d", ed25519.SignatureSize, len(signature))
	}

	sigStructure := []any{"Signature1", protectedBytes, []byte{}, payload}
	sigInput, err := cbor.Marshal(sigStructure)
	if err != nil {
		t.Fatal(err)
	}

	pub, err := Ed25519PublicKey(testSeed)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), sigInput, signature) {
		t.Fatal("Ed25519 signature does not verify against derived public key")
	}

	// A tampered payload must not verify.
	tampered := append([]byte{}, sigInput...)
	tampered[len(tampered)-1] ^= 0xff
	if ed25519.Verify(ed25519.PublicKey(pub), tampered, signature) {
		t.Fatal("signature verified tampered input")
	}
}

func TestGenerateDocToken_Ed25519_Claims(t *testing.T) {
	token, err := GenerateDocToken(testEdKey, testIssuer, "doc123", "user1", "https://relay.example.com", "read-only", 3600)
	if err != nil {
		t.Fatal(err)
	}

	arr := decodeCOSESign1(t, token)
	var payload []byte
	if err := cbor.Unmarshal(arr[2], &payload); err != nil {
		t.Fatal(err)
	}
	var claims map[int64]cbor.RawMessage
	if err := cbor.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}

	var scope string
	if err := cbor.Unmarshal(claims[-80201], &scope); err != nil {
		t.Fatal(err)
	}
	if scope != "doc:doc123:r" {
		t.Fatalf("expected scope doc:doc123:r, got %q", scope)
	}

	var issuer string
	if err := cbor.Unmarshal(claims[1], &issuer); err != nil {
		t.Fatal(err)
	}
	if issuer != testIssuer {
		t.Fatalf("expected issuer %q, got %q", testIssuer, issuer)
	}
}

func TestGenerateDocToken_Ed25519_BadSeedLength(t *testing.T) {
	badKey := Key{Type: KeyTypeEd25519, Bytes: []byte("too-short"), ID: "k"}
	if _, err := GenerateDocToken(badKey, testIssuer, "doc123", "user1", "aud", "full", 3600); err == nil {
		t.Fatal("expected error for short seed")
	}
}

func TestGenerateDocToken_UnknownKeyType(t *testing.T) {
	badKey := Key{Type: "rsa", Bytes: testSeed, ID: "k"}
	if _, err := GenerateDocToken(badKey, testIssuer, "doc123", "user1", "aud", "full", 3600); err == nil {
		t.Fatal("expected error for unknown key type")
	}
}
