package crypt

// selectable.go lets the sender choose how file data is encrypted.
//
// Every cipher here implements the standard cipher.AEAD interface, so the
// transfer loops (sendData / receiveData) keep calling EncryptAEADTo and
// DecryptAEADInPlace without knowing which algorithm is underneath.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// Names of the selectable data ciphers.
const (
	CipherAES256GCM  = "aes-256-gcm"
	CipherAES128GCM  = "aes-128-gcm"
	CipherChaCha20   = "chacha20"
	CipherAESCTRHMAC = "aes-256-ctr-hmac"
	CipherRSA        = "rsa"
	CipherXORDemo    = "xor-demo"
	CipherNone       = "none"

	// DefaultCipher is what stock croc uses; it stays wire compatible.
	DefaultCipher = CipherAES256GCM

	// SessionKeySize is the size of the random key wrapped with RSA.
	SessionKeySize = 32
)

var cipherAliases = map[string]string{
	"aes-256-gcm": CipherAES256GCM, "aes": CipherAES256GCM, "aes-gcm": CipherAES256GCM,
	"aes256": CipherAES256GCM, "aes-256": CipherAES256GCM, "aes256-gcm": CipherAES256GCM,
	"aes-128-gcm": CipherAES128GCM, "aes128": CipherAES128GCM, "aes-128": CipherAES128GCM, "aes128-gcm": CipherAES128GCM,
	"chacha20": CipherChaCha20, "xchacha20": CipherChaCha20, "chacha": CipherChaCha20,
	"chacha20-poly1305": CipherChaCha20, "xchacha20-poly1305": CipherChaCha20,
	"aes-256-ctr-hmac": CipherAESCTRHMAC, "aes-ctr-hmac": CipherAESCTRHMAC, "ctr-hmac": CipherAESCTRHMAC, "aes-ctr": CipherAESCTRHMAC,
	"rsa": CipherRSA, "rsa-oaep": CipherRSA, "rsa-aes": CipherRSA,
	"xor-demo": CipherXORDemo, "xor": CipherXORDemo,
	"none": CipherNone, "plain": CipherNone, "off": CipherNone, "plaintext": CipherNone, "no": CipherNone,
}

// AvailableCiphers lists the canonical cipher names.
func AvailableCiphers() []string {
	return []string{CipherAES256GCM, CipherAES128GCM, CipherChaCha20, CipherAESCTRHMAC, CipherRSA, CipherXORDemo, CipherNone}
}

// NormalizeCipher maps a name or alias to its canonical name. An empty name
// means the default cipher.
func NormalizeCipher(name string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return DefaultCipher, nil
	}
	if canonical, ok := cipherAliases[n]; ok {
		return canonical, nil
	}
	return "", fmt.Errorf("unknown cipher %q (available: %s)", name, strings.Join(AvailableCiphers(), ", "))
}

// IsInsecureCipher reports whether the cipher does not protect file contents.
func IsInsecureCipher(name string) bool {
	n, err := NormalizeCipher(name)
	return err == nil && (n == CipherNone || n == CipherXORDemo)
}

// deriveKey derives a per-cipher key with HKDF-SHA256 so that two different
// algorithms never share the same key.
func deriveKey(secret, salt []byte, name string, length int) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, salt, "croc data cipher "+name, length)
}

// NewDataCipher returns the AEAD used for file chunks.
// pakeKey is the 32-byte key agreed with PAKE (c.Key); sessionKey is only used
// by "rsa" (the random key that was transported with RSA-OAEP).
func NewDataCipher(name string, pakeKey, sessionKey []byte) (cipher.AEAD, error) {
	n, err := NormalizeCipher(name)
	if err != nil {
		return nil, err
	}
	if len(pakeKey) == 0 {
		return nil, errors.New("missing PAKE key")
	}
	switch n {
	case CipherAES256GCM:
		// identical to stock croc
		return NewAESGCM(pakeKey)
	case CipherAES128GCM:
		k, err := deriveKey(pakeKey, nil, n, 16)
		if err != nil {
			return nil, err
		}
		return NewAESGCM(k)
	case CipherChaCha20:
		k, err := deriveKey(pakeKey, nil, n, chacha20poly1305.KeySize)
		if err != nil {
			return nil, err
		}
		return chacha20poly1305.NewX(k)
	case CipherAESCTRHMAC:
		k, err := deriveKey(pakeKey, nil, n, 64)
		if err != nil {
			return nil, err
		}
		return newCTRHMAC(k[:32], k[32:])
	case CipherRSA:
		if len(sessionKey) != SessionKeySize {
			return nil, fmt.Errorf("rsa cipher needs a %d-byte session key", SessionKeySize)
		}
		// data key depends on BOTH the RSA-transported key and the PAKE key
		k, err := deriveKey(sessionKey, pakeKey, n, 32)
		if err != nil {
			return nil, err
		}
		return NewAESGCM(k)
	case CipherXORDemo:
		k, err := deriveKey(pakeKey, nil, n, 32)
		if err != nil {
			return nil, err
		}
		return &xorDemoAEAD{key: k}, nil
	case CipherNone:
		return nullAEAD{}, nil
	}
	return nil, fmt.Errorf("unsupported cipher %q", n)
}

// sliceForAppend extends in by n bytes, reusing its capacity when possible.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

// ---------------------------------------------------------------- none

// nullAEAD sends data as-is: no confidentiality, no integrity.
type nullAEAD struct{}

func (nullAEAD) NonceSize() int { return 0 }
func (nullAEAD) Overhead() int  { return 0 }
func (nullAEAD) Seal(dst, _, plaintext, _ []byte) []byte {
	ret, out := sliceForAppend(dst, len(plaintext))
	copy(out, plaintext)
	return ret
}
func (nullAEAD) Open(dst, _, ciphertext, _ []byte) ([]byte, error) {
	ret, out := sliceForAppend(dst, len(ciphertext))
	copy(out, ciphertext)
	return ret, nil
}

// ---------------------------------------------------------------- xor-demo

// xorDemoAEAD is deliberately INSECURE: a repeating-key XOR without nonce or
// authentication. It exists only to show why home-made crypto is dangerous.
type xorDemoAEAD struct{ key []byte }

func (*xorDemoAEAD) NonceSize() int { return 0 }
func (*xorDemoAEAD) Overhead() int  { return 0 }
func (x *xorDemoAEAD) xor(dst, in []byte) []byte {
	ret, out := sliceForAppend(dst, len(in))
	for i := 0; i < len(in); i++ { // naive byte loop on purpose
		out[i] = in[i] ^ x.key[i%len(x.key)]
	}
	return ret
}
func (x *xorDemoAEAD) Seal(dst, _, plaintext, _ []byte) []byte { return x.xor(dst, plaintext) }
func (x *xorDemoAEAD) Open(dst, _, ciphertext, _ []byte) ([]byte, error) {
	return x.xor(dst, ciphertext), nil
}

// ---------------------------------------------------------------- AES-CTR + HMAC

// ctrHMAC is encrypt-then-MAC: AES-256-CTR for confidentiality and
// HMAC-SHA256 over (ad, nonce, ciphertext) for integrity.
type ctrHMAC struct {
	block  cipher.Block
	macKey []byte
}

func newCTRHMAC(encKey, macKey []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	return &ctrHMAC{block: b, macKey: append([]byte(nil), macKey...)}, nil
}

func (*ctrHMAC) NonceSize() int { return aes.BlockSize }
func (*ctrHMAC) Overhead() int  { return sha256.Size }

func (c *ctrHMAC) tag(nonce, ciphertext, ad []byte) []byte {
	m := hmac.New(sha256.New, c.macKey)
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(ad)))
	m.Write(l[:])
	m.Write(ad)
	m.Write(nonce)
	m.Write(ciphertext)
	return m.Sum(nil)
}

func (c *ctrHMAC) Seal(dst, nonce, plaintext, ad []byte) []byte {
	if len(nonce) != aes.BlockSize {
		panic("crypt: incorrect nonce length for aes-256-ctr-hmac")
	}
	ret, out := sliceForAppend(dst, len(plaintext)+sha256.Size)
	ct := out[:len(plaintext)]
	cipher.NewCTR(c.block, nonce).XORKeyStream(ct, plaintext)
	copy(out[len(plaintext):], c.tag(nonce, ct, ad))
	return ret
}

func (c *ctrHMAC) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	if len(nonce) != aes.BlockSize || len(ciphertext) < sha256.Size {
		return nil, errors.New("crypt: message authentication failed")
	}
	ct := ciphertext[:len(ciphertext)-sha256.Size]
	gotTag := ciphertext[len(ciphertext)-sha256.Size:]
	// constant-time comparison prevents timing attacks on the tag
	if subtle.ConstantTimeCompare(c.tag(nonce, ct, ad), gotTag) != 1 {
		return nil, errors.New("crypt: message authentication failed")
	}
	ret, out := sliceForAppend(dst, len(ct))
	cipher.NewCTR(c.block, nonce).XORKeyStream(out, ct)
	return ret, nil
}

// ---------------------------------------------------------------- RSA key transport

var rsaOAEPLabel = []byte("croc rsa session key v1")

// NewSessionKey returns a fresh random key for RSA transport.
func NewSessionKey() ([]byte, error) {
	k := make([]byte, SessionKeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// WrapKeyRSA encrypts a session key with the recipient's public key (RSA-OAEP-SHA256).
func WrapKeyRSA(pub *rsa.PublicKey, key []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, rsaOAEPLabel)
}

// UnwrapKeyRSA decrypts a session key with the recipient's private key.
func UnwrapKeyRSA(priv *rsa.PrivateKey, wrapped []byte) ([]byte, error) {
	k, err := rsa.DecryptOAEP(sha256.New(), nil, priv, wrapped, rsaOAEPLabel)
	if err != nil {
		return nil, errors.New("cannot unwrap the RSA session key (wrong private key?)")
	}
	if len(k) != SessionKeySize {
		return nil, errors.New("unwrapped RSA session key has the wrong size")
	}
	return k, nil
}

// GenerateRSAKeyFiles writes <base>.pem (private, PKCS#8) and <base>.pub.pem
// (public, PKIX) and returns their paths.
func GenerateRSAKeyFiles(base string, bits int) (privPath, pubPath string, err error) {
	if bits < 2048 {
		return "", "", fmt.Errorf("RSA keys must be at least 2048 bits, got %d", bits)
	}
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", "", err
	}
	privPath, pubPath = base+".pem", base+".pub.pem"
	for _, p := range []string{privPath, pubPath} {
		if _, statErr := os.Stat(p); statErr == nil {
			return "", "", fmt.Errorf("%s already exists, refusing to overwrite", p)
		}
	}
	if err = os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return "", "", err
	}
	if err = os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		return "", "", err
	}
	return privPath, pubPath, nil
}

func readPEM(path string) (*pem.Block, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM data found", path)
	}
	return block, nil
}

// LoadRSAPublicKey reads a PEM public key (PKIX "PUBLIC KEY" or PKCS#1 "RSA PUBLIC KEY").
func LoadRSAPublicKey(path string) (*rsa.PublicKey, error) {
	block, err := readPEM(path)
	if err != nil {
		return nil, err
	}
	if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: not an RSA public key: %w", path, err)
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an RSA public key", path)
	}
	return pub, nil
}

// LoadRSAPrivateKey reads a PEM private key (PKCS#8 or PKCS#1).
func LoadRSAPrivateKey(path string) (*rsa.PrivateKey, error) {
	block, err := readPEM(path)
	if err != nil {
		return nil, err
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: not an RSA private key: %w", path, err)
	}
	priv, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an RSA private key", path)
	}
	return priv, nil
}
