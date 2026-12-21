package stage3

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
)

// The test program that runs inside the enclave. IT IS NOT THE CHECKER: it
// signs whatever claims the server outside hands it, with no verdicts
// checked. It exists to answer four questions of open question 14: does
// the measured image get the key, does another image not, is debug mode
// refused, and does AWS accept a token signed inside the enclave.

// Ask is what the server outside sends in. The credentials are the
// server's own temporary role credentials; the key service decides by the
// enclave's measurement, not by them alone.
type Ask struct {
	Region          string         `json:"region"`
	AccessKeyID     string         `json:"access_key_id"`
	SecretAccessKey string         `json:"secret_access_key"`
	SessionToken    string         `json:"session_token"`
	KeyID           string         `json:"key_id"`
	Ciphertext      string         `json:"ciphertext"` // the stored key pair, base64
	Claims          map[string]any `json:"claims"`
	TokenKeyID      string         `json:"token_key_id"`
}

// Answer is what comes back out. Never the key.
type Answer struct {
	Token string `json:"token,omitempty"`
	// Randomness is the name of the enclave kernel's hardware random
	// source, as the kernel reports it.
	Randomness string `json:"randomness,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Decrypter turns the stored key pair into the private key, inside the
// enclave. The real one runs AWS's own enclave tool.
type Decrypter func(a Ask) (der []byte, err error)

const rngPath = "/sys/devices/virtual/misc/hw_random/rng_current"

// ServeOne answers one connection.
func ServeOne(conn net.Conn, decrypt Decrypter) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	var a Ask
	ans := Answer{}
	if b, err := os.ReadFile(rngPath); err == nil {
		ans.Randomness = strings.TrimSpace(string(b))
	}
	dec := json.NewDecoder(bufio.NewReader(conn))
	if err := dec.Decode(&a); err != nil {
		ans.Error = "unreadable request"
	} else if tok, err := signInside(a, decrypt); err != nil {
		ans.Error = err.Error()
	} else {
		ans.Token = tok
	}
	_ = json.NewEncoder(conn).Encode(ans)
}

func signInside(a Ask, decrypt Decrypter) (string, error) {
	der, err := decrypt(a)
	if err != nil {
		return "", fmt.Errorf("the key service did not release the key: %w", err)
	}
	var key *ecdsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		key, _ = k.(*ecdsa.PrivateKey)
	} else if k, err := x509.ParseECPrivateKey(der); err == nil {
		key = k
	}
	if key == nil {
		return "", errors.New("the released key is not a P-256 private key in a known form")
	}
	return rolepin.Sign(a.Claims, key, a.TokenKeyID)
}

// AskEnclave sends one request over an open connection and reads the answer.
func AskEnclave(conn net.Conn, a Ask) (Answer, error) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	if err := json.NewEncoder(conn).Encode(a); err != nil {
		return Answer{}, err
	}
	var ans Answer
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&ans); err != nil {
		return Answer{}, errors.New("no answer from the enclave")
	}
	return ans, nil
}

// ParsePublicKey reads the public key the key service returns for a key
// pair (base64 of a DER public key).
func ParsePublicKey(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve.Params().BitSize != 256 {
		return nil, errors.New("not a P-256 public key")
	}
	return pub, nil
}

// VerifyToken checks that a token was signed by the private half of pub.
func VerifyToken(token string, pub *ecdsa.PublicKey) error {
	t, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return err
	}
	var claims map[string]any
	return t.Claims(pub, &claims)
}
