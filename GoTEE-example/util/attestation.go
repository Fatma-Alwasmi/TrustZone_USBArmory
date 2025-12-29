// Copyright (c) The GoTEE authors. All Rights Reserved.
//
// Use of this source code is governed by the license
// that can be found in the LICENSE file.

package util

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// Hardcoded WOTS private key (secret) for the Secure OS
// In a real implementation, this would be securely provisioned
var SecureOSPrivateKey = []byte{
	0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,
	0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
}

// WOTS parameters
const (
	WOTSHashSize = 32 // SHA-256
	WOTSw        = 4  // Winternitz parameter (log2 of number of hashes)
	WOTSN        = 16 // Number of hash chains (simplified)
)

// AttestationRequest represents a request for attestation
type AttestationRequest struct {
	Nonce uint64 // Nonce to prevent replay attacks
}

// AttestationResponse contains the measurement and signature
type AttestationResponse struct {
	Measurement [32]byte // SHA-256 hash of applet code
	Signature   []byte   // WOTS signature
	Nonce       uint64   // Echo back the nonce
}

// MeasureCode computes SHA-256 hash of the given code bytes
func MeasureCode(code []byte) [32]byte {
	return sha256.Sum256(code)
}

// WOTSSign creates a simplified Winternitz One-Time Signature
// This is a lightweight implementation for demonstration
func WOTSSign(message [32]byte, privateKey []byte) []byte {
	signature := make([]byte, 0, WOTSN*WOTSHashSize)

	// For each chunk of the message, create a hash chain
	for i := 0; i < WOTSN; i++ {
		// Extract message chunk (2 bytes per chain for 16 chains = 32 bytes)
		var messageChunk uint16
		if i*2+1 < len(message) {
			messageChunk = binary.BigEndian.Uint16(message[i*2 : i*2+2])
		}

		// Use message chunk to determine number of hashes
		// With w=4, we hash 0-15 times based on message chunk modulo 16
		iterations := int(messageChunk % 16)

		// Start with private key chunk
		chainStart := sha256.Sum256(append(privateKey, byte(i)))
		current := chainStart[:]

		// Hash the required number of times
		for j := 0; j < iterations; j++ {
			hash := sha256.Sum256(current)
			current = hash[:]
		}

		signature = append(signature, current...)
	}

	return signature
}

// WOTSVerify verifies a WOTS signature
// Returns true if signature is valid
func WOTSVerify(message [32]byte, signature []byte, publicKey []byte) bool {
	if len(signature) != WOTSN*WOTSHashSize {
		return false
	}

	// Derive public key from signature and compare
	for i := 0; i < WOTSN; i++ {
		// Extract message chunk
		var messageChunk uint16
		if i*2+1 < len(message) {
			messageChunk = binary.BigEndian.Uint16(message[i*2 : i*2+2])
		}

		iterations := int(messageChunk % 16)
		sigChunk := signature[i*WOTSHashSize : (i+1)*WOTSHashSize]

		// Hash from signature to public key
		current := sigChunk
		for j := iterations; j < 15; j++ {
			hash := sha256.Sum256(current)
			current = hash[:]
		}

		// Compare with public key chunk
		expectedPubKeyChunk := publicKey[i*WOTSHashSize : (i+1)*WOTSHashSize]
		for k := 0; k < WOTSHashSize; k++ {
			if current[k] != expectedPubKeyChunk[k] {
				return false
			}
		}
	}

	return true
}

// GenerateWOTSPublicKey generates the public key from private key
// This would be pre-shared with the nonsecure OS
func GenerateWOTSPublicKey(privateKey []byte) []byte {
	publicKey := make([]byte, 0, WOTSN*WOTSHashSize)

	for i := 0; i < WOTSN; i++ {
		// Start with private key chunk
		chainStart := sha256.Sum256(append(privateKey, byte(i)))
		current := chainStart[:]

		// Hash to maximum (15 times for w=4)
		for j := 0; j < 15; j++ {
			hash := sha256.Sum256(current)
			current = hash[:]
		}

		publicKey = append(publicKey, current...)
	}

	return publicKey
}

// FormatAttestation formats an attestation response for display
func FormatAttestation(resp *AttestationResponse) string {
	return fmt.Sprintf("Measurement: %x\nNonce: %d\nSignature Length: %d bytes",
		resp.Measurement, resp.Nonce, len(resp.Signature))
}
