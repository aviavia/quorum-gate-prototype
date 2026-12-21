package gate

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
)

// RequestPath is the one endpoint the gate serves to requesters.
const RequestPath = "/v1/requests"

// maxHTTPBody is slightly above the action parser's own limit, so an
// oversized body still reaches the gate, is refused there and is logged.
const maxHTTPBody = 32 << 10

// response is what a requester is told: the outcome and a fixed reason code.
// It never echoes request text and never carries a credential.
type response struct {
	ActionID    string `json:"action_id,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Outcome     string `json:"outcome"`
	Reason      string `json:"reason,omitempty"`
}

// Handler serves POST /v1/requests. Every request that reaches the gate gets
// a log entry, including malformed ones. The requester's identity proof
// travels in a header, apart from the request itself. The status code follows the outcome:
// 200 when the action was performed (or, in observe-only mode, judged), 403
// when it was refused, 502 when it was approved but could not be performed.
func (g *Gate) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(RequestPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, response{Outcome: declog.Refused, Reason: ReasonMalformed})
			return
		}
		// Read one byte past the limit so an oversized body is seen as such
		// rather than silently cut to a valid prefix.
		body, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBody+1))
		if err != nil {
			body = nil // an unreadable body is refused and logged as malformed
		}
		res := g.Handle(r.Context(), body, r.Header.Get(identity.Header))
		writeJSON(w, statusFor(res.Outcome), response{
			ActionID: res.ActionID, Fingerprint: res.Fingerprint, Outcome: res.Outcome, Reason: res.Reason,
		})
	})
	return mux
}

func statusFor(outcome string) int {
	switch outcome {
	case declog.Executed, declog.WouldAllow, declog.WouldRefuse:
		return http.StatusOK
	case declog.ExecutionFailed:
		return http.StatusBadGateway
	default:
		return http.StatusForbidden
	}
}

func writeJSON(w http.ResponseWriter, status int, v response) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
