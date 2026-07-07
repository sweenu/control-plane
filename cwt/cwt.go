package cwt

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const DefaultIssuer = "relay-control-plane"

const (
	KeyTypeHMAC    = "hmac"
	KeyTypeEd25519 = "ed25519"
)

// Key is the signing key material for token generation.
type Key struct {
	// Type is KeyTypeHMAC or KeyTypeEd25519. An empty value means HMAC for
	// backward compatibility with keys stored before key types existed.
	Type string
	// Bytes is the 32-byte HMAC secret or the 32-byte Ed25519 seed.
	Bytes []byte
	// ID is the COSE kid, which relay-server uses to select its configured key.
	ID string
}

// Ed25519PublicKey derives the raw 32-byte public key from an Ed25519 seed.
func Ed25519PublicKey(seed []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), nil
}

// GenerateDocToken creates a CWT token for document access.
// Authorization should be "full" (→ rw) or "read-only" (→ r).
func GenerateDocToken(key Key, issuer string, docId string, userId string, audience string, authorization string, expirySeconds int) (string, error) {
	suffix := authSuffix(authorization)
	scope := fmt.Sprintf("doc:%s:%s", docId, suffix)
	return generateToken(key, issuer, userId, audience, scope, expirySeconds)
}

// GenerateFileToken creates a CWT token for file access.
// Authorization should be "full" (→ rw) or "read-only" (→ r).
func GenerateFileToken(key Key, issuer string, docId string, userId string, audience string, authorization string, expirySeconds int, fileHash string) (string, error) {
	suffix := authSuffix(authorization)
	scope := fmt.Sprintf("file:%s:%s:%s", fileHash, docId, suffix)
	return generateToken(key, issuer, userId, audience, scope, expirySeconds)
}

func authSuffix(authorization string) string {
	if authorization == "full" {
		return "rw"
	}
	return "r"
}

func generateToken(key Key, issuer string, userId string, audience string, scope string, expirySeconds int) (string, error) {
	now := uint64(time.Now().Unix())
	exp := now + uint64(expirySeconds)
	if issuer == "" {
		issuer = DefaultIssuer
	}

	claims := buildClaimsMap(issuer, userId, audience, exp, now, scope)
	payload, err := cbor.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encoding claims: %w", err)
	}

	var coseBytes []byte
	var coseTag uint64
	switch key.Type {
	case KeyTypeEd25519:
		coseBytes, err = buildCOSESign1(payload, key)
		coseTag = 18 // COSE_Sign1
	case KeyTypeHMAC, "":
		coseBytes, err = buildCOSEMac0(payload, key)
		coseTag = 17 // COSE_Mac0
	default:
		return "", fmt.Errorf("unsupported key type %q", key.Type)
	}
	if err != nil {
		return "", err
	}

	// Wrap with the COSE CBOR tag, then tag 61 (CWT)
	taggedCose := cbor.Tag{Number: coseTag, Content: cbor.RawMessage(coseBytes)}
	taggedCoseBytes, err := cbor.Marshal(taggedCose)
	if err != nil {
		return "", fmt.Errorf("encoding COSE tag: %w", err)
	}

	tagged61 := cbor.Tag{Number: 61, Content: cbor.RawMessage(taggedCoseBytes)}
	cwtBytes, err := cbor.Marshal(tagged61)
	if err != nil {
		return "", fmt.Errorf("encoding CWT tag: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(cwtBytes), nil
}

// buildCOSEMac0 builds a COSE_Mac0 = [protected, unprotected, payload, tag]
// authenticated with HMAC-SHA-256 truncated to 8 bytes (alg 4, HMAC 256/64).
func buildCOSEMac0(payload []byte, key Key) ([]byte, error) {
	protectedBytes, err := cbor.Marshal(buildProtectedHeaders(4, key.ID))
	if err != nil {
		return nil, fmt.Errorf("encoding protected headers: %w", err)
	}

	tag, err := computeMAC(protectedBytes, payload, key.Bytes)
	if err != nil {
		return nil, fmt.Errorf("computing MAC: %w", err)
	}

	coseMac0 := []cbor.RawMessage{
		mustMarshal(protectedBytes), // bstr-wrapped protected headers
		mustMarshal(map[any]any{}),  // empty unprotected headers
		mustMarshal(payload),        // bstr-wrapped payload
		mustMarshal(tag),            // bstr-wrapped tag
	}

	coseBytes, err := cbor.Marshal(coseMac0)
	if err != nil {
		return nil, fmt.Errorf("encoding COSE_Mac0: %w", err)
	}
	return coseBytes, nil
}

// buildCOSESign1 builds a COSE_Sign1 = [protected, unprotected, payload,
// signature] signed with Ed25519 (alg -8, EdDSA). The signature covers
// Sig_structure = ["Signature1", protected, external_aad, payload], mirroring
// the MAC_structure used for COSE_Mac0 (RFC 9052 §4.4).
func buildCOSESign1(payload []byte, key Key) ([]byte, error) {
	if len(key.Bytes) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed must be %d bytes, got %d", ed25519.SeedSize, len(key.Bytes))
	}

	protectedBytes, err := cbor.Marshal(buildProtectedHeaders(-8, key.ID))
	if err != nil {
		return nil, fmt.Errorf("encoding protected headers: %w", err)
	}

	sigStructure := []any{
		"Signature1",
		protectedBytes,
		[]byte{}, // external_aad (empty)
		payload,
	}
	sigInput, err := cbor.Marshal(sigStructure)
	if err != nil {
		return nil, fmt.Errorf("encoding Sig_structure: %w", err)
	}

	priv := ed25519.NewKeyFromSeed(key.Bytes)
	signature := ed25519.Sign(priv, sigInput)

	coseSign1 := []cbor.RawMessage{
		mustMarshal(protectedBytes), // bstr-wrapped protected headers
		mustMarshal(map[any]any{}),  // empty unprotected headers
		mustMarshal(payload),        // bstr-wrapped payload
		mustMarshal(signature),      // bstr-wrapped signature
	}

	coseBytes, err := cbor.Marshal(coseSign1)
	if err != nil {
		return nil, fmt.Errorf("encoding COSE_Sign1: %w", err)
	}
	return coseBytes, nil
}

// buildClaimsMap builds a CBOR map with integer keys per CWT spec.
func buildClaimsMap(issuer, subject, audience string, exp, iat uint64, scope string) map[int64]any {
	return map[int64]any{
		1:      issuer,   // iss
		2:      subject,  // sub
		3:      audience, // aud
		4:      exp,      // exp
		6:      iat,      // iat
		-80201: scope,    // scope (private claim)
	}
}

// buildProtectedHeaders builds the COSE protected headers map.
// Key 1 = algorithm (4 = HMAC_256_64, -8 = EdDSA), Key 4 = key_id.
func buildProtectedHeaders(alg int, keyId string) map[int]any {
	return map[int]any{
		1: alg,
		4: []byte(keyId), // kid
	}
}

// computeMAC computes HMAC-SHA-256 over the MAC_structure, truncated to 8 bytes.
// MAC_structure = ['MAC0', protected_bytes, external_aad, payload]
func computeMAC(protectedBytes, payload, key []byte) ([]byte, error) {
	macStructure := []any{
		"MAC0",
		protectedBytes,
		[]byte{}, // external_aad (empty)
		payload,
	}

	macInput, err := cbor.Marshal(macStructure)
	if err != nil {
		return nil, fmt.Errorf("encoding MAC_structure: %w", err)
	}

	mac := hmac.New(sha256.New, key)
	mac.Write(macInput)
	fullMAC := mac.Sum(nil)

	return fullMAC[:8], nil
}

func mustMarshal(v any) cbor.RawMessage {
	b, err := cbor.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("cbor.Marshal: %v", err))
	}
	return b
}
