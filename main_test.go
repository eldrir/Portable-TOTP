//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

// ------------------------------------------------------------
// generateTOTP
// ------------------------------------------------------------

func TestGenerateTOTP_Format(t *testing.T) {
	// JBSWY3DPEHPK3PXP is a well-known test secret (decodes to "Hello!")
	code, remaining := generateTOTP("JBSWY3DPEHPK3PXP")

	// Code must be "XXX XXX" format
	matched, err := regexp.MatchString(`^\d{3} \d{3}$`, code)
	if err != nil {
		t.Fatalf("regex error: %v", err)
	}
	if !matched {
		t.Errorf("expected code format 'XXX XXX', got %q", code)
	}

	// Remaining seconds must be 1–30
	if remaining < 1 || remaining > 30 {
		t.Errorf("expected remaining in [1,30], got %d", remaining)
	}
}

func TestGenerateTOTP_NoPadding(t *testing.T) {
	// Secret without padding should still work (auto-padded internally)
	code, _ := generateTOTP("JBSWY3DPEHPK3PXP")
	if code == "ERROR" {
		t.Error("valid secret returned ERROR")
	}
}

func TestGenerateTOTP_MixedCase(t *testing.T) {
	// Lowercase input should work (uppercased internally)
	code, _ := generateTOTP("jbswy3dpehpk3pxp")
	if code == "ERROR" {
		t.Error("lowercase valid secret returned ERROR")
	}
}

func TestGenerateTOTP_WithWhitespace(t *testing.T) {
	code, _ := generateTOTP("  JBSWY3DPEHPK3PXP  ")
	if code == "ERROR" {
		t.Error("secret with whitespace returned ERROR")
	}
}

func TestGenerateTOTP_InvalidSecret(t *testing.T) {
	code, _ := generateTOTP("!!!INVALID!!!")
	if code != "ERROR" {
		t.Errorf("expected ERROR for invalid secret, got %q", code)
	}
}

func TestGenerateTOTP_EmptySecret(t *testing.T) {
	code, _ := generateTOTP("")
	if code == "ERROR" {
		// Empty string base32-decodes to empty bytes — HMAC still works
		// but let's just verify it doesn't panic
		t.Log("empty secret returned ERROR (acceptable)")
	}
}

// ------------------------------------------------------------
// validateSecret
// ------------------------------------------------------------

func TestValidateSecret_Valid(t *testing.T) {
	tests := []struct {
		name   string
		secret string
	}{
		{"standard", "JBSWY3DPEHPK3PXP"},
		{"lowercase", "jbswy3dpehpk3pxp"},
		{"needs auto-padding", "MFRGGZDFMY"},
		{"with whitespace", "  JBSWY3DPEHPK3PXP  "},
		{"short", "MFRA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !validateSecret(tt.secret) {
				t.Errorf("expected valid for %q", tt.secret)
			}
		})
	}
}

func TestValidateSecret_Invalid(t *testing.T) {
	tests := []struct {
		name   string
		secret string
	}{
		{"empty", ""},
		{"only spaces", "   "},
		{"invalid chars", "!!!@@@"},
		{"digit one", "1111"}, // '1' is not valid base32
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if validateSecret(tt.secret) {
				t.Errorf("expected invalid for %q", tt.secret)
			}
		})
	}
}

// ------------------------------------------------------------
// stripOverlay (supports both TOTPKEYS and ENCRKEYS magics)
// ------------------------------------------------------------

func buildOverlay(original []byte, keys []TOTPKey) []byte {
	jsonData, _ := json.Marshal(keys)
	lenBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(lenBuf, uint32(len(jsonData)))
	result := make([]byte, 0, len(original)+len(jsonData)+12)
	result = append(result, original...)
	result = append(result, jsonData...)
	result = append(result, lenBuf...)
	result = append(result, overlayMagic...)
	return result
}

func buildEncryptedOverlay(original []byte, blob []byte) []byte {
	lenBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(lenBuf, uint32(len(blob)))
	result := make([]byte, 0, len(original)+len(blob)+12)
	result = append(result, original...)
	result = append(result, blob...)
	result = append(result, lenBuf...)
	result = append(result, encryptedMagic...)
	return result
}

func TestStripOverlay_WithOverlay(t *testing.T) {
	original := []byte("FAKE_EXE_DATA_HERE")
	keys := []TOTPKey{{Name: "Test", Secret: "JBSWY3DPEHPK3PXP"}}
	data := buildOverlay(original, keys)

	stripped := stripOverlay(data)
	if string(stripped) != string(original) {
		t.Errorf("expected %q, got %q", original, stripped)
	}
}

func TestStripOverlay_WithEncryptedOverlay(t *testing.T) {
	original := []byte("FAKE_EXE_DATA_HERE")
	blob := []byte("some-encrypted-blob-data")
	data := buildEncryptedOverlay(original, blob)

	stripped := stripOverlay(data)
	if string(stripped) != string(original) {
		t.Errorf("expected %q, got %q", original, stripped)
	}
}

func TestStripOverlay_NoOverlay(t *testing.T) {
	data := []byte("JUST_PLAIN_DATA_NO_OVERLAY")
	stripped := stripOverlay(data)
	if string(stripped) != string(data) {
		t.Error("stripOverlay modified data without overlay")
	}
}

func TestStripOverlay_Short(t *testing.T) {
	data := []byte("SHORT")
	stripped := stripOverlay(data)
	if string(stripped) != string(data) {
		t.Error("stripOverlay modified data shorter than 12 bytes")
	}
}

func TestStripOverlay_EmptyKeys(t *testing.T) {
	original := []byte("EXE_BYTES")
	data := buildOverlay(original, []TOTPKey{})
	stripped := stripOverlay(data)
	if string(stripped) != string(original) {
		t.Errorf("expected %q, got %q", original, stripped)
	}
}

// ------------------------------------------------------------
// readOverlayBlob
// ------------------------------------------------------------

func TestReadOverlayBlob_Plaintext(t *testing.T) {
	keys := []TOTPKey{{Name: "Test", Secret: "JBSWY3DPEHPK3PXP"}}
	data := buildOverlay([]byte("FAKE_EXE"), keys)

	tmpFile, err := os.CreateTemp("", "totp_test_*.bin")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Write(data)
	tmpFile.Close()

	blob, ot := readOverlayBlob(tmpFile.Name())
	if ot != overlayPlaintext {
		t.Fatalf("expected overlayPlaintext, got %d", ot)
	}
	if blob == nil {
		t.Fatal("expected blob, got nil")
	}
}

func TestReadOverlayBlob_Encrypted(t *testing.T) {
	encBlob := []byte("encrypted-data-here")
	data := buildEncryptedOverlay([]byte("FAKE_EXE"), encBlob)

	tmpFile, err := os.CreateTemp("", "totp_test_*.bin")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Write(data)
	tmpFile.Close()

	blob, ot := readOverlayBlob(tmpFile.Name())
	if ot != overlayEncrypted {
		t.Fatalf("expected overlayEncrypted, got %d", ot)
	}
	if !bytes.Equal(blob, encBlob) {
		t.Error("blob content mismatch")
	}
}

func TestReadOverlayBlob_NoOverlay(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "totp_test_*.bin")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Write([]byte("PLAIN_FILE"))
	tmpFile.Close()

	_, ot := readOverlayBlob(tmpFile.Name())
	if ot != overlayNone {
		t.Fatalf("expected overlayNone, got %d", ot)
	}
}

// ------------------------------------------------------------
// readKeysFromFile (legacy plaintext)
// ------------------------------------------------------------

func TestReadKeysFromFile_ValidOverlay(t *testing.T) {
	keys := []TOTPKey{
		{Name: "Work", Secret: "JBSWY3DPEHPK3PXP"},
		{Name: "Personal", Secret: "MFRA"},
	}
	data := buildOverlay([]byte("FAKE_EXE"), keys)

	tmpFile, err := os.CreateTemp("", "totp_test_*.bin")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.Write(data); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	tmpFile.Close()

	result := readKeysFromFile(tmpFile.Name())
	if result == nil {
		t.Fatal("expected keys, got nil")
	}
	if len(result) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(result))
	}
	if result[0].Name != "Work" || result[0].Secret != "JBSWY3DPEHPK3PXP" {
		t.Errorf("key 0 mismatch: %+v", result[0])
	}
	if result[1].Name != "Personal" || result[1].Secret != "MFRA" {
		t.Errorf("key 1 mismatch: %+v", result[1])
	}
}

func TestReadKeysFromFile_NoOverlay(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "totp_test_*.bin")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	defer os.Remove(tmpFile.Name())

	tmpFile.Write([]byte("PLAIN_FILE_NO_OVERLAY"))
	tmpFile.Close()

	result := readKeysFromFile(tmpFile.Name())
	if result != nil {
		t.Errorf("expected nil for file without overlay, got %+v", result)
	}
}

func TestReadKeysFromFile_NonExistent(t *testing.T) {
	result := readKeysFromFile("/nonexistent/path/totp_test.bin")
	if result != nil {
		t.Error("expected nil for nonexistent file")
	}
}

func TestReadKeysFromFile_EmptyFile(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "totp_test_*.bin")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	result := readKeysFromFile(tmpFile.Name())
	if result != nil {
		t.Error("expected nil for empty file")
	}
}

// ------------------------------------------------------------
// rgb
// ------------------------------------------------------------

func TestRgb(t *testing.T) {
	tests := []struct {
		r, g, b  byte
		expected uintptr
	}{
		{255, 0, 0, 0x000000FF},   // red
		{0, 255, 0, 0x0000FF00},   // green
		{0, 0, 255, 0x00FF0000},   // blue
		{255, 255, 255, 0x00FFFFFF}, // white
		{0, 0, 0, 0x00000000},     // black
		{0x12, 0x34, 0x56, 0x00563412},
	}
	for _, tt := range tests {
		got := rgb(tt.r, tt.g, tt.b)
		if got != tt.expected {
			t.Errorf("rgb(%d,%d,%d) = 0x%06X, want 0x%06X", tt.r, tt.g, tt.b, got, tt.expected)
		}
	}
}

// ------------------------------------------------------------
// PBKDF2
// ------------------------------------------------------------

func TestPBKDF2_KnownVector(t *testing.T) {
	// RFC 6070 test vector 1: PBKDF2-HMAC-SHA256
	// password = "password", salt = "salt", iterations = 1, keyLen = 32
	password := []byte("password")
	salt := []byte("salt")
	dk := pbkdf2SHA256(password, salt, 1, 32)
	if len(dk) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(dk))
	}
	// Verify against manually computed value:
	// For PBKDF2-HMAC-SHA256 with 1 iteration, result = HMAC-SHA256(password, salt || 0x00000001)
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	expected := mac.Sum(nil)
	if !bytes.Equal(dk, expected) {
		t.Errorf("PBKDF2 with 1 iteration mismatch\ngot:    %x\nexpect: %x", dk, expected)
	}
}

func TestPBKDF2_DeterministicOutput(t *testing.T) {
	password := []byte("test-passphrase")
	salt := []byte("fixed-salt-1234!")
	dk1 := pbkdf2SHA256(password, salt, 1000, 32)
	dk2 := pbkdf2SHA256(password, salt, 1000, 32)
	if !bytes.Equal(dk1, dk2) {
		t.Error("PBKDF2 not deterministic with same inputs")
	}
}

func TestPBKDF2_DifferentPasswords(t *testing.T) {
	salt := []byte("same-salt")
	dk1 := pbkdf2SHA256([]byte("password1"), salt, 100, 32)
	dk2 := pbkdf2SHA256([]byte("password2"), salt, 100, 32)
	if bytes.Equal(dk1, dk2) {
		t.Error("different passwords produced same key")
	}
}

func TestPBKDF2_DifferentSalts(t *testing.T) {
	password := []byte("same-password")
	dk1 := pbkdf2SHA256(password, []byte("salt-a"), 100, 32)
	dk2 := pbkdf2SHA256(password, []byte("salt-b"), 100, 32)
	if bytes.Equal(dk1, dk2) {
		t.Error("different salts produced same key")
	}
}

// ------------------------------------------------------------
// encryptKeys / decryptKeys
// ------------------------------------------------------------

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	original := []TOTPKey{
		{Name: "Work", Secret: "JBSWY3DPEHPK3PXP"},
		{Name: "Personal", Secret: "MFRA"},
	}
	blob, err := encryptKeys(original, "my-passphrase")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if len(blob) < pbkdf2SaltLen+gcmNonceLen {
		t.Fatalf("blob too short: %d bytes", len(blob))
	}

	result, err := decryptKeys(blob, "my-passphrase")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if len(result) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(result))
	}
	if result[0].Name != "Work" || result[0].Secret != "JBSWY3DPEHPK3PXP" {
		t.Errorf("key 0 mismatch: %+v", result[0])
	}
	if result[1].Name != "Personal" || result[1].Secret != "MFRA" {
		t.Errorf("key 1 mismatch: %+v", result[1])
	}
}

func TestEncryptDecrypt_EmptyKeys(t *testing.T) {
	original := []TOTPKey{}
	blob, err := encryptKeys(original, "pass")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	result, err := decryptKeys(blob, "pass")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if len(result) != 0 {
		t.Errorf("expected 0 keys, got %d", len(result))
	}
}

func TestDecrypt_WrongPassphrase(t *testing.T) {
	original := []TOTPKey{{Name: "Test", Secret: "JBSWY3DPEHPK3PXP"}}
	blob, err := encryptKeys(original, "correct-pass")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	_, err = decryptKeys(blob, "wrong-pass")
	if err == nil {
		t.Error("expected error for wrong passphrase, got nil")
	}
}

func TestDecrypt_CorruptedBlob(t *testing.T) {
	original := []TOTPKey{{Name: "Test", Secret: "JBSWY3DPEHPK3PXP"}}
	blob, err := encryptKeys(original, "pass")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	// Corrupt a byte in the ciphertext
	blob[len(blob)-1] ^= 0xFF
	_, err = decryptKeys(blob, "pass")
	if err == nil {
		t.Error("expected error for corrupted blob, got nil")
	}
}

func TestDecrypt_TooShort(t *testing.T) {
	_, err := decryptKeys([]byte("short"), "pass")
	if err == nil {
		t.Error("expected error for too-short blob, got nil")
	}
}

func TestEncrypt_DifferentBlobsEachTime(t *testing.T) {
	keys := []TOTPKey{{Name: "Test", Secret: "JBSWY3DPEHPK3PXP"}}
	blob1, _ := encryptKeys(keys, "pass")
	blob2, _ := encryptKeys(keys, "pass")
	// Random salt + nonce means blobs differ each time
	if bytes.Equal(blob1, blob2) {
		t.Error("two encryptions produced identical blobs (salt/nonce reuse)")
	}
}
