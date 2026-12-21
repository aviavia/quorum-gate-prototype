package checker

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// KeyRequest is what the enclave needs to obtain its signing key from the
// key service. The credentials are the server's own short-lived role
// credentials. They do not release the key by themselves: the key service
// releases it only to the measured enclave image.
type KeyRequest struct {
	Region          string `json:"region"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	KMSKeyID        string `json:"kms_key_id"`
	// Ciphertext is the stored, encrypted signing key, base64.
	Ciphertext string `json:"ciphertext"`
}

// Message is one request to the enclave.
type Message struct {
	Request
	Key KeyRequest `json:"key"`
}

// Reply is the enclave's answer. It never holds the key.
type Reply struct {
	Token string `json:"token,omitempty"`
	// Refused is true when the checker decided against the request, as
	// opposed to failing to work.
	Refused bool   `json:"refused,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Decrypter turns the stored key into the private key's DER bytes, inside
// the enclave, through AWS's own enclave tool.
type Decrypter func(KeyRequest) ([]byte, error)

// Port is where the checker listens inside the enclave.
const Port = 5006

const maxMessage = 256 * 1024

// Server answers requests inside the enclave.
type Server struct {
	Trust   *Trust
	Decrypt Decrypter

	mu     sync.Mutex
	cached [sha256.Size]byte
	key    *ecdsa.PrivateKey
}

// signingKey returns the key for the given stored copy, asking the key
// service only the first time. The decision is always made before this is
// called, so a refused request never touches the key.
func (s *Server) signingKey(k KeyRequest) (*ecdsa.PrivateKey, error) {
	sum := sha256.Sum256([]byte(k.KMSKeyID + "\n" + k.Ciphertext))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil && s.cached == sum {
		return s.key, nil
	}
	der, err := s.Decrypt(k)
	if err != nil {
		return nil, errors.New("the key service did not release the signing key")
	}
	var key *ecdsa.PrivateKey
	if p, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		key, _ = p.(*ecdsa.PrivateKey)
	} else if p, err := x509.ParseECPrivateKey(der); err == nil {
		key = p
	}
	if key == nil || key.Curve.Params().BitSize != 256 {
		return nil, errors.New("the released key is not a P-256 private key")
	}
	s.key, s.cached = key, sum
	return key, nil
}

// Answer handles one message.
func (s *Server) Answer(m Message) Reply {
	claims, err := s.Trust.Claims(m.Request)
	if err != nil {
		return Reply{Refused: true, Error: err.Error()}
	}
	key, err := s.signingKey(m.Key)
	if err != nil {
		return Reply{Error: err.Error()}
	}
	tok, err := signClaims(claims, key, s.Trust.TokenKeyID)
	if err != nil {
		return Reply{Error: "signing failed"}
	}
	return Reply{Token: tok}
}

// ServeConn reads one message from the connection, answers and closes.
func (s *Server) ServeConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Minute))
	var reply Reply
	func() {
		defer func() {
			if recover() != nil {
				reply = Reply{Error: "internal error"}
			}
		}()
		dec := json.NewDecoder(bufio.NewReader(io.LimitReader(conn, maxMessage)))
		dec.DisallowUnknownFields()
		var m Message
		if err := dec.Decode(&m); err != nil {
			reply = Reply{Refused: true, Error: "unreadable request"}
			return
		}
		reply = s.Answer(m)
	}()
	_ = json.NewEncoder(conn).Encode(reply)
}

// Serve answers connections until the listener fails. One at a time: the
// checker has nothing to gain from doing two things at once.
func (s *Server) Serve(l net.Listener) error {
	if s.Trust == nil || s.Decrypt == nil {
		return errors.New("checker: not configured")
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		s.ServeConn(conn)
	}
}

// ErrRefused is returned by Client.Token when the checker decided against
// the request.
var ErrRefused = errors.New("the checker refused")

// Client asks the checker from the server outside the enclave.
type Client struct {
	// Dial opens a connection to the enclave.
	Dial func(ctx context.Context) (net.Conn, error)
	// Key supplies what the enclave needs to obtain its key, with fresh
	// credentials.
	Key func(ctx context.Context) (KeyRequest, error)
}

// Token asks for the token for one approved action.
func (c *Client) Token(ctx context.Context, a action.RawAction, verdicts []verdict.Verdict) (string, error) {
	k, err := c.Key(ctx)
	if err != nil {
		return "", errors.New("checker client: no credentials for the key service")
	}
	conn, err := c.Dial(ctx)
	if err != nil {
		return "", errors.New("checker client: cannot reach the checker")
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	} else {
		_ = conn.SetDeadline(time.Now().Add(time.Minute))
	}
	if err := json.NewEncoder(conn).Encode(Message{Request: Request{Action: a, Verdicts: verdicts}, Key: k}); err != nil {
		return "", errors.New("checker client: cannot send")
	}
	var r Reply
	if err := json.NewDecoder(bufio.NewReader(io.LimitReader(conn, maxMessage))).Decode(&r); err != nil {
		return "", errors.New("checker client: no answer")
	}
	switch {
	case r.Token != "" && r.Error == "" && !r.Refused:
		return r.Token, nil
	case r.Refused:
		return "", ErrRefused
	}
	return "", errors.New("checker client: the checker failed: " + r.Error)
}
