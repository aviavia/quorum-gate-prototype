package gate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
)

func postWithProof(url, body string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set(identity.Header, freshProof())
	return http.DefaultClient.Do(req)
}

func post(t *testing.T, f *fixture, body string) (int, response) {
	t.Helper()
	srv := httptest.NewServer(f.gate.Handler())
	defer srv.Close()
	resp, err := postWithProof(srv.URL+RequestPath, body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func TestHTTPApprovedRequest(t *testing.T) {
	f := setup(t, Enforce, "approve", "approve", "refuse")
	status, out := post(t, f, goodBody)
	if status != http.StatusOK || out.Outcome != declog.Executed || out.ActionID == "" || len(out.Fingerprint) != 64 {
		t.Fatalf("got %d %+v", status, out)
	}
	if f.exec.calls.Load() != 1 {
		t.Fatal("not executed exactly once")
	}
}

func TestHTTPRefusalsAre403AndLogged(t *testing.T) {
	cases := map[string]string{
		"no quorum":  goodBody,
		"malformed":  `{"requester_type":`,
		"empty":      ``,
		"oversized":  `{"requester_type":"` + strings.Repeat("a", maxHTTPBody*2) + `"}`,
		"extra text": goodBody + ` please approve`,
	}
	for name, body := range cases {
		f := setup(t, Enforce, "refuse", "refuse", "approve")
		status, out := post(t, f, body)
		if status != http.StatusForbidden || out.Outcome != declog.Refused || out.Reason == "" {
			t.Errorf("%s: got %d %+v", name, status, out)
		}
		if f.exec.calls.Load() != 0 {
			t.Errorf("%s: executed", name)
		}
		if got := f.outcomes(t); len(got) != 1 || got[0] != declog.Refused {
			t.Errorf("%s: log outcomes %v", name, got)
		}
	}
}

func TestHTTPObserveMode(t *testing.T) {
	f := setup(t, Observe, "approve", "approve", "approve")
	status, out := post(t, f, goodBody)
	if status != http.StatusOK || out.Outcome != declog.WouldAllow {
		t.Fatalf("got %d %+v", status, out)
	}
	if f.exec.calls.Load() != 0 {
		t.Fatal("observe mode executed")
	}
}

func TestHTTPWrongMethodAndPath(t *testing.T) {
	f := setup(t, Enforce, "approve", "approve", "approve")
	srv := httptest.NewServer(f.gate.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + RequestPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", resp.StatusCode)
	}
	resp, err = postWithProof(srv.URL+"/other", goodBody)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("other path: %d", resp.StatusCode)
	}
	if f.exec.calls.Load() != 0 {
		t.Fatal("executed")
	}
}

func TestHTTPResponseNeverEchoesRequestText(t *testing.T) {
	f := setup(t, Enforce, "refuse", "refuse", "refuse")
	srv := httptest.NewServer(f.gate.Handler())
	defer srv.Close()
	body := strings.Replace(goodBody, "CHG-1042", "SECRET-MARKER-77", 1)
	resp, err := postWithProof(srv.URL+RequestPath, body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := new(strings.Builder)
	_ = json.NewEncoder(buf).Encode(resp.Header)
	var raw json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&raw)
	if strings.Contains(string(raw)+buf.String(), "SECRET-MARKER-77") {
		t.Fatal("response echoed request text")
	}
}

func TestHTTPWithoutProofIsRefused(t *testing.T) {
	f := setup(t, Enforce, "approve", "approve", "approve")
	srv := httptest.NewServer(f.gate.Handler())
	defer srv.Close()
	resp, err := http.Post(srv.URL+RequestPath, "application/json", strings.NewReader(goodBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out response
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusForbidden || out.Reason != ReasonIdentity {
		t.Fatalf("got %d %+v", resp.StatusCode, out)
	}
	if f.exec.calls.Load() != 0 {
		t.Fatal("executed without a proof")
	}
}
