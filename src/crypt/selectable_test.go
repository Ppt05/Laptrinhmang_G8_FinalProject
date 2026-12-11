package crypt

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"testing"
)

func testPAKEKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func newTestCipher(t testing.TB, name string, pakeKey []byte) []byte {
	t.Helper()
	if name == CipherRSA {
		return bytes.Repeat([]byte{7}, SessionKeySize)
	}
	return nil
}

func TestNormalizeCipher(t *testing.T) {
	cases := map[string]string{
		"": CipherAES256GCM, "AES": CipherAES256GCM, "aes-gcm": CipherAES256GCM,
		"aes128": CipherAES128GCM, "xchacha20": CipherChaCha20, "aes-ctr-hmac": CipherAESCTRHMAC,
		"rsa-oaep": CipherRSA, "xor": CipherXORDemo, "plain": CipherNone, "off": CipherNone,
	}
	for in, want := range cases {
		got, err := NormalizeCipher(in)
		if err != nil || got != want {
			t.Errorf("NormalizeCipher(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeCipher("des"); err == nil {
		t.Error("expected error for unknown cipher des")
	}
	if !IsInsecureCipher("none") || !IsInsecureCipher("xor") || IsInsecureCipher("chacha20") {
		t.Error("IsInsecureCipher wrong")
	}
}

func TestRoundTripAllCiphers(t *testing.T) {
	secret := []byte("MAT_KHAU_GIAN_DIEP_2026 " + string(bytes.Repeat([]byte("x"), 1000)))
	for _, name := range AvailableCiphers() {
		t.Run(name, func(t *testing.T) {
			key := testPAKEKey(1)
			aead, err := NewDataCipher(name, key, newTestCipher(t, name, key))
			if err != nil {
				t.Fatal(err)
			}
			enc, err := EncryptAEAD(secret, aead)
			if err != nil {
				t.Fatal(err)
			}
			leaks := bytes.Contains(enc, []byte("MAT_KHAU_GIAN_DIEP"))
			if name == CipherNone && !leaks {
				t.Error("none should send the plaintext unchanged")
			}
			if name != CipherNone && leaks {
				t.Error("ciphertext leaks the secret")
			}
			// same path receiveData uses: in-place decryption
			dec, err := DecryptAEADInPlace(append([]byte(nil), enc...), aead)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(dec, secret) {
				t.Fatal("round trip mismatch")
			}
			// buffer-reusing encryption path used by sendData
			buf := make([]byte, 0, 4096)
			enc2, err := EncryptAEADTo(buf, secret, aead)
			if err != nil {
				t.Fatal(err)
			}
			dec2, err := DecryptAEAD(enc2, aead)
			if err != nil || !bytes.Equal(dec2, secret) {
				t.Fatal("EncryptAEADTo round trip failed")
			}
		})
	}
}

func TestTamperDetected(t *testing.T) {
	for _, name := range []string{CipherAES256GCM, CipherAES128GCM, CipherChaCha20, CipherAESCTRHMAC, CipherRSA} {
		key := testPAKEKey(2)
		aead, err := NewDataCipher(name, key, newTestCipher(t, name, key))
		if err != nil {
			t.Fatal(err)
		}
		enc, _ := EncryptAEAD([]byte("hello tamper test"), aead)
		enc[len(enc)/2] ^= 0x01
		if _, err := DecryptAEAD(enc, aead); err == nil {
			t.Errorf("%s: tampering was not detected", name)
		}
	}
}

func TestWrongKeyFails(t *testing.T) {
	for _, name := range []string{CipherAES256GCM, CipherAES128GCM, CipherChaCha20, CipherAESCTRHMAC, CipherRSA} {
		a, _ := NewDataCipher(name, testPAKEKey(3), newTestCipher(t, name, nil))
		b, _ := NewDataCipher(name, testPAKEKey(4), newTestCipher(t, name, nil))
		enc, _ := EncryptAEAD([]byte("secret"), a)
		if _, err := DecryptAEAD(enc, b); err == nil {
			t.Errorf("%s: decrypted with the wrong PAKE key", name)
		}
	}
}

func TestCiphersUseDifferentKeys(t *testing.T) {
	key := testPAKEKey(5)
	a256, _ := NewDataCipher(CipherAES256GCM, key, nil)
	a128, _ := NewDataCipher(CipherAES128GCM, key, nil)
	enc, _ := EncryptAEAD([]byte("secret"), a256)
	if _, err := DecryptAEAD(enc, a128); err == nil {
		t.Error("aes-128-gcm opened aes-256-gcm data: keys are shared")
	}
}

func TestAES256GCMMatchesUpstream(t *testing.T) {
	key := testPAKEKey(6)
	sel, _ := NewDataCipher(CipherAES256GCM, key, nil)
	enc, _ := EncryptAEAD([]byte("compat"), sel)
	// stock croc decrypts with crypt.Decrypt(data, c.Key)
	dec, err := Decrypt(enc, key)
	if err != nil || string(dec) != "compat" {
		t.Fatalf("default cipher not compatible with upstream: %v", err)
	}
}

// TestXORDemoLeaksKey shows the attack: croc puts the 8-byte file offset at the
// start of every chunk, so an eavesdropper knows that plaintext and recovers
// the first 8 bytes of the XOR key from any captured chunk.
func TestXORDemoLeaksKey(t *testing.T) {
	aead, _ := NewDataCipher(CipherXORDemo, testPAKEKey(8), nil)
	x := aead.(*xorDemoAEAD)
	chunk := make([]byte, 64)
	binary.LittleEndian.PutUint64(chunk[:8], 0) // first chunk: offset 0
	copy(chunk[8:], "top secret file contents")
	captured, _ := EncryptAEAD(chunk, aead)
	var known [8]byte // attacker knows the offset is 0
	recovered := make([]byte, 8)
	for i := range 8 {
		recovered[i] = captured[i] ^ known[i]
	}
	if !bytes.Equal(recovered, x.key[:8]) {
		t.Fatal("expected the attack to recover the first 8 key bytes")
	}
	t.Logf("recovered key bytes: %x", recovered)
}

func TestRSAKeyTransport(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath, err := GenerateRSAKeyFiles(filepath.Join(dir, "ban-b"), 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := GenerateRSAKeyFiles(filepath.Join(dir, "ban-b"), 2048); err == nil {
		t.Error("expected refusal to overwrite existing key")
	}
	pub, err := LoadRSAPublicKey(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := LoadRSAPrivateKey(privPath)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := NewSessionKey()
	wrapped, err := WrapKeyRSA(pub, k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapKeyRSA(priv, wrapped)
	if err != nil || !bytes.Equal(got, k) {
		t.Fatal("unwrap failed")
	}
	otherPriv, _, err := GenerateRSAKeyFiles(filepath.Join(dir, "other"), 2048)
	if err != nil {
		t.Fatal(err)
	}
	wrong, _ := LoadRSAPrivateKey(otherPriv)
	if _, err := UnwrapKeyRSA(wrong, wrapped); err == nil {
		t.Error("wrong RSA private key unwrapped the session key")
	}
	if _, err := NewDataCipher(CipherRSA, testPAKEKey(1), nil); err == nil {
		t.Error("rsa cipher without session key should fail")
	}
}

func BenchmarkDataCiphers(b *testing.B) {
	chunk := bytes.Repeat([]byte{0xAB}, 32*1024)
	for _, name := range AvailableCiphers() {
		b.Run(name, func(b *testing.B) {
			key := testPAKEKey(9)
			aead, err := NewDataCipher(name, key, newTestCipher(b, name, key))
			if err != nil {
				b.Fatal(err)
			}
			buf := make([]byte, 0, len(chunk)+64)
			b.SetBytes(int64(len(chunk)))
			for b.Loop() {
				enc, _ := EncryptAEADTo(buf, chunk, aead)
				if _, err := DecryptAEADInPlace(enc, aead); err != nil {
					b.Fatal(err)
				}
				buf = enc[:0]
			}
		})
	}
}

func BenchmarkRSAWrapUnwrap(b *testing.B) {
	dir := b.TempDir()
	privPath, pubPath, err := GenerateRSAKeyFiles(filepath.Join(dir, "k"), 2048)
	if err != nil {
		b.Fatal(err)
	}
	pub, _ := LoadRSAPublicKey(pubPath)
	priv, _ := LoadRSAPrivateKey(privPath)
	k, _ := NewSessionKey()
	for b.Loop() {
		w, _ := WrapKeyRSA(pub, k)
		if _, err := UnwrapKeyRSA(priv, w); err != nil {
			b.Fatal(err)
		}
	}
}
