package croc

// cipher_select.go negotiates the file-data cipher between sender and
// recipient. The choice travels inside SenderInfo, which is encrypted and
// authenticated with the PAKE key, so a relay can neither read nor downgrade it.

import (
	"errors"
	"fmt"

	"github.com/schollz/croc/v11/src/crypt"
)

// selectableCipherFeature is advertised during PAKE so a sender can refuse a
// non-default cipher early when the recipient runs a stock croc.
const selectableCipherFeature = "selectable-cipher-v1"

// ValidateCipherOptions checks cipher related options before connecting.
func ValidateCipherOptions(o *Options) error {
	name, err := crypt.NormalizeCipher(o.Cipher)
	if err != nil {
		return err
	}
	if o.IsSender {
		o.Cipher = name
		if name == crypt.CipherRSA {
			if o.RSAPublicKeyFile == "" {
				return errors.New("--cipher rsa needs the recipient's public key: --rsa-pub <file.pub.pem>")
			}
			if _, err := crypt.LoadRSAPublicKey(o.RSAPublicKeyFile); err != nil {
				return fmt.Errorf("cannot load RSA public key: %w", err)
			}
		} else if o.RSAPublicKeyFile != "" {
			return errors.New("--rsa-pub is only used with --cipher rsa")
		}
		return nil
	}
	if o.RSAPrivateKeyFile != "" {
		if _, err := crypt.LoadRSAPrivateKey(o.RSAPrivateKeyFile); err != nil {
			return fmt.Errorf("cannot load RSA private key: %w", err)
		}
	}
	return nil
}

// installSenderDataCipher builds the sender's data cipher and returns the
// values to announce in SenderInfo. It runs after every PAKE (also on reconnect).
func (c *Client) installSenderDataCipher() (name string, wrappedKey []byte, err error) {
	name, err = crypt.NormalizeCipher(c.Options.Cipher)
	if err != nil {
		return "", nil, err
	}
	if name != crypt.DefaultCipher && !c.peerSelectableCipher {
		return "", nil, fmt.Errorf("the recipient's croc does not support --cipher %s; ask them to use the modified croc or send with the default cipher", name)
	}
	var sessionKey []byte
	if name == crypt.CipherRSA {
		pub, errLoad := crypt.LoadRSAPublicKey(c.Options.RSAPublicKeyFile)
		if errLoad != nil {
			return "", nil, fmt.Errorf("cannot load RSA public key: %w", errLoad)
		}
		if sessionKey, err = crypt.NewSessionKey(); err != nil {
			return "", nil, err
		}
		if wrappedKey, err = crypt.WrapKeyRSA(pub, sessionKey); err != nil {
			return "", nil, err
		}
	}
	aead, err := crypt.NewDataCipher(name, c.Key, sessionKey)
	if err != nil {
		return "", nil, err
	}
	c.dataAEAD = aead
	c.dataCipher = name
	if name == crypt.DefaultCipher {
		// leave the field empty so stock croc sees exactly the old message
		return "", nil, nil
	}
	return name, wrappedKey, nil
}

// installReceiverDataCipher reads the sender's choice and installs the
// matching cipher. A sender without the Cipher field (stock croc) means
// aes-256-gcm.
func (c *Client) installReceiverDataCipher(info SenderInfo) error {
	name, err := crypt.NormalizeCipher(info.Cipher)
	if err != nil {
		return fmt.Errorf("sender chose an unsupported cipher: %w", err)
	}
	if c.Options.RequireEncryption && crypt.IsInsecureCipher(name) {
		return fmt.Errorf("refusing transfer: the sender chose cipher %q and --require-encryption is set", name)
	}
	if name == crypt.DefaultCipher {
		// the AES-256-GCM cipher installed after PAKE is already correct
		c.dataCipher = name
		return nil
	}
	var sessionKey []byte
	if name == crypt.CipherRSA {
		if c.Options.RSAPrivateKeyFile == "" {
			return errors.New("the sender used --cipher rsa: receive again with --rsa-key <your-private-key.pem>")
		}
		priv, errLoad := crypt.LoadRSAPrivateKey(c.Options.RSAPrivateKeyFile)
		if errLoad != nil {
			return fmt.Errorf("cannot load RSA private key: %w", errLoad)
		}
		if sessionKey, err = crypt.UnwrapKeyRSA(priv, info.WrappedKey); err != nil {
			return err
		}
	}
	aead, err := crypt.NewDataCipher(name, c.Key, sessionKey)
	if err != nil {
		return err
	}
	c.dataAEAD = aead
	c.dataCipher = name
	return nil
}
