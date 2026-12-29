package forensic

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

var (
	ErrInvalidPrivateKey = errors.New("invalid Ed25519 private key")
	ErrInvalidPublicKey  = errors.New("invalid Ed25519 public key")
	ErrSignatureMismatch = errors.New("signature verification failed")
	ErrInvalidSignature  = errors.New("malformed signature encoding")
)

// Signer handles digital signing of forensic records and periodic batch checkpoints.
type Signer struct {
	keyID      string
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
}

// NewSigner creates a new Signer instance with an existing Ed25519 keypair.
func NewSigner(keyID string, privKey ed25519.PrivateKey) (*Signer, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	pub := privKey.Public().(ed25519.PublicKey)
	return &Signer{
		keyID:      keyID,
		privateKey: privKey,
		publicKey:  pub,
	}, nil
}

// GenerateSigner creates a Signer with a freshly generated Ed25519 keypair (useful for testing or ephemeral nodes).
func GenerateSigner(keyID string) (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return &Signer{
		keyID:      keyID,
		privateKey: priv,
		publicKey:  pub,
	}, nil
}

// KeyID returns the signer's key identifier.
func (s *Signer) KeyID() string {
	return s.keyID
}

// PublicKey returns the signer's public key.
func (s *Signer) PublicKey() ed25519.PublicKey {
	return s.publicKey
}

// SignRecord signs a ForensicRecord using the signer's private key.
// The signature is calculated over the record's CanonicalBytes().
func (s *Signer) SignRecord(record *ForensicRecord) error {
	if record == nil {
		return errors.New("record cannot be nil")
	}
	sig := ed25519.Sign(s.privateKey, record.CanonicalBytes())
	record.Signature = hex.EncodeToString(sig)
	return nil
}

// SignCheckpoint signs an EvidenceCheckpoint.
func (s *Signer) SignCheckpoint(cp *EvidenceCheckpoint) error {
	if cp == nil {
		return errors.New("checkpoint cannot be nil")
	}
	return cp.Sign(s.privateKey, s.keyID)
}

// Verifier validates signatures on forensic records and checkpoints.
type Verifier struct {
	publicKeys map[string]ed25519.PublicKey // keyID -> public key
}

// NewVerifier initializes a signature verifier with trusted public keys.
func NewVerifier(trustedKeys map[string]ed25519.PublicKey) *Verifier {
	keys := make(map[string]ed25519.PublicKey)
	for k, v := range trustedKeys {
		if len(v) == ed25519.PublicKeySize {
			keys[k] = v
		}
	}
	return &Verifier{publicKeys: keys}
}

// AddKey adds or updates a trusted public key.
func (v *Verifier) AddKey(keyID string, pubKey ed25519.PublicKey) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	v.publicKeys[keyID] = pubKey
	return nil
}

// VerifyRecord verifies the signature on a ForensicRecord.
func (v *Verifier) VerifyRecord(record *ForensicRecord, pubKey ed25519.PublicKey) error {
	if record == nil {
		return errors.New("record cannot be nil")
	}
	if record.Signature == "" {
		return errors.New("record has no signature")
	}
	sigBytes, err := hex.DecodeString(record.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}

	if !ed25519.Verify(pubKey, record.CanonicalBytes(), sigBytes) {
		return ErrSignatureMismatch
	}
	return nil
}

// VerifyCheckpoint verifies the signature on an EvidenceCheckpoint.
func (v *Verifier) VerifyCheckpoint(cp *EvidenceCheckpoint) error {
	if cp == nil {
		return errors.New("checkpoint cannot be nil")
	}
	pubKey, ok := v.publicKeys[cp.SignerKeyID]
	if !ok {
		return fmt.Errorf("untrusted signer key ID: %s", cp.SignerKeyID)
	}
	if !cp.Verify(pubKey) {
		return ErrSignatureMismatch
	}
	return nil
}
