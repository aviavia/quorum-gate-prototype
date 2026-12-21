package verifier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/gateauth"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// JudgePath is the one endpoint a verifier serves.
const JudgePath = "/v1/judge"

// maxBodyBytes bounds a request or response body. A raw action is small.
const maxBodyBytes = 32 << 10

// judgeRequest is what the gate sends: the raw action and the requester's
// identity proof, which this verifier checks for itself.
type judgeRequest struct {
	Action        action.RawAction `json:"action"`
	IdentityProof string           `json:"identity_proof"`
	// Facts is what the gate read about the target. The verifier does not
	// decide on it; see Service.JudgeShown.
	Facts facts.Facts `json:"facts,omitempty"`
}

// Handler serves POST /v1/judge. The request must carry the gate's signature
// over the exact body; without it nothing is parsed, no rule runs and no
// model is asked. The body is a raw action as JSON; unknown fields are
// rejected, so nothing outside the structured action can ride in.
// A 200 carries a signed verdict, approve or refuse. Anything else carries
// no verdict.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(JudgePath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			http.Error(w, "invalid action", http.StatusBadRequest)
			return
		}
		if !gateauth.Valid(s.gateKey, body, r.Header.Get(gateauth.Header)) {
			http.Error(w, "not from the gate", http.StatusUnauthorized)
			return
		}
		a, shown, proof, err := decodeRequest(bytes.NewReader(body))
		if err != nil {
			http.Error(w, "invalid action", http.StatusBadRequest)
			return
		}
		v, err := s.JudgeShown(r.Context(), a, shown, proof)
		if err != nil {
			// Detail stays in the verifier; the caller learns only that
			// there is no verdict.
			http.Error(w, "no verdict", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	})
	return mux
}

func decodeRequest(r io.Reader) (action.RawAction, facts.Facts, string, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var req judgeRequest
	if err := dec.Decode(&req); err != nil {
		return action.RawAction{}, nil, "", err
	}
	if dec.More() {
		return action.RawAction{}, nil, "", errors.New("trailing data")
	}
	if err := req.Action.Validate(); err != nil {
		return action.RawAction{}, nil, "", err
	}
	if err := req.Facts.Validate(); err != nil {
		return action.RawAction{}, nil, "", err
	}
	return req.Action, req.Facts, req.IdentityProof, nil
}

// Client is the gate's side of one verifier. It satisfies the gate's
// Verifier interface. It does not check the signature; the gate and the
// checker do that against the verifier's public key.
type Client struct {
	id       string
	gateKey  ed25519.PrivateKey
	endpoint string
	http     *http.Client
}

// NewClient points at one verifier's base address, for example
// "https://verifier-1.internal:8443". Redirects are refused, so a verifier
// cannot hand the request to another host. gateKey is the gate's own
// signing key; every request is signed with it.
func NewClient(id, baseURL string, gateKey ed25519.PrivateKey, hc *http.Client) (*Client, error) {
	if len(gateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("verifier client: no gate signing key")
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("verifier client: invalid address")
	}
	if id == "" {
		return nil, errors.New("verifier client: no verifier id")
	}
	c := http.Client{}
	if hc != nil {
		c = *hc
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{id: id, gateKey: gateKey, endpoint: u.JoinPath(JudgePath).String(), http: &c}, nil
}

// ID is the verifier this client expects to hear from.
func (c *Client) ID() string { return c.id }

// Judge sends the raw action and the identity proof, and returns the verifier's signed verdict. Any
// transport error, non-200 status or malformed reply is an error, which the
// gate counts as unreachable.
func (c *Client) Judge(ctx context.Context, a action.RawAction, identityProof string) (verdict.Verdict, error) {
	return c.JudgeShown(ctx, a, nil, identityProof)
}

// JudgeShown is Judge with the facts the gate read, for the verifier to
// compare with its own reading.
func (c *Client) JudgeShown(ctx context.Context, a action.RawAction, shown facts.Facts, identityProof string) (verdict.Verdict, error) {
	body, err := json.Marshal(judgeRequest{Action: a, IdentityProof: identityProof, Facts: shown})
	if err != nil {
		return verdict.Verdict{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return verdict.Verdict{}, err
	}
	sig, err := gateauth.Sign(c.gateKey, body)
	if err != nil {
		return verdict.Verdict{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(gateauth.Header, sig)
	resp, err := c.http.Do(req)
	if err != nil {
		return verdict.Verdict{}, fmt.Errorf("verifier %s: %w", c.id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return verdict.Verdict{}, fmt.Errorf("verifier %s: status %d", c.id, resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	var v verdict.Verdict
	if err := dec.Decode(&v); err != nil {
		return verdict.Verdict{}, fmt.Errorf("verifier %s: malformed reply", c.id)
	}
	if v.VerifierID != c.id {
		return verdict.Verdict{}, fmt.Errorf("verifier %s: reply names another verifier", c.id)
	}
	return v, nil
}
