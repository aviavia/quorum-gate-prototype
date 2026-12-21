// Package mistral is the model adapter for a verifier that uses a Mistral
// model, over plain HTTPS (chat completions). The same adapter serves
// Mistral's hosted API and a model the customer hosts behind a server that
// speaks the same protocol. No vendor library.
//
// Anything other than one clean, complete answer from the configured model
// is an error, which the verifier turns into "no verdict".
package mistral

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/wire"
)

const (
	// DefaultModel is a dated release, not an alias that can move. Mistral's
	// model list confirmed the name on 2026-12-19 (not deprecated); no judging
	// call has been answered yet, so the request format is unconfirmed.
	DefaultModel   = "mistral-small-2603"
	DefaultBaseURL = "https://api.mistral.ai"
	// maxTokens leaves room for reasoning. Mistral Large 4 reasons before it
	// answers: with 256 it spent all 256 thinking and stopped with
	// finish_reason "length" (found live on 2026-12-20). Only tokens used are
	// billed; mistral-small-2603 answers in about 9.
	maxTokens = 2048
)

// Config is this verifier's own model configuration.
type Config struct {
	// APIKey may be empty only when BaseURL names a self-hosted server.
	APIKey       string
	Model        string // empty means DefaultModel
	BaseURL      string // empty means DefaultBaseURL
	Instructions string // empty means verifier.Instructions
	HTTPClient   *http.Client
}

// Model asks one Mistral model to judge a raw action.
type Model struct {
	c   Config
	url string
}

// New checks the configuration. It makes no network call.
func New(c Config) (*Model, error) {
	if c.APIKey == "" && c.BaseURL == "" {
		return nil, errors.New("mistral: no API key")
	}
	if c.Model == "" {
		c.Model = DefaultModel
	}
	if err := wire.CheckModel(c.Model); err != nil {
		return nil, fmt.Errorf("mistral: %w", err)
	}
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	if err := wire.CheckBaseURL(c.BaseURL); err != nil {
		return nil, fmt.Errorf("mistral: %w", err)
	}
	if c.Instructions == "" {
		c.Instructions = verifier.Instructions
	}
	if len(c.Instructions) > verifier.MaxInstructionsBytes {
		return nil, errors.New("mistral: instructions too long")
	}
	c.HTTPClient = wire.Client(c.HTTPClient)
	return &Model{c: c, url: strings.TrimRight(c.BaseURL, "/") + "/v1/chat/completions"}, nil
}

type response struct {
	Model   string `json:"model"`
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
	} `json:"usage"`
}

// contentText reads the answer text. The hosted API returns a list of
// chunks; a self-hosted server returns a plain string. Exactly one piece of
// text is accepted either way.
func contentText(raw json.RawMessage) (string, error) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, nil
	}
	var chunks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &chunks); err != nil {
		return "", errors.New("malformed answer")
	}
	var text string
	n := 0
	for _, c := range chunks {
		switch c.Type {
		case "text":
			text = c.Text
			n++
		case "thinking":
			// The model's working. Not part of the answer.
		default:
			return "", errors.New("malformed answer")
		}
	}
	if n != 1 {
		return "", errors.New("expected exactly one answer")
	}
	return text, nil
}

// Judge returns true only for a complete, well-formed "approve".
func (m *Model) Judge(ctx context.Context, a action.RawAction) (bool, error) {
	ans, err := m.JudgeDetailed(ctx, a)
	return err == nil && ans.Approve, err
}

// JudgeDetailed is Judge with the token counts and model name of the answer.
func (m *Model) JudgeDetailed(ctx context.Context, a action.RawAction) (verifier.Answer, error) {
	return m.JudgeWithFacts(ctx, a, nil)
}

// JudgeWithFacts is JudgeDetailed with a facts object shown next to the
// action. With no facts the model is shown exactly what JudgeDetailed shows.
func (m *Model) JudgeWithFacts(ctx context.Context, a action.RawAction, facts verifier.Facts) (verifier.Answer, error) {
	var none verifier.Answer
	fields, err := verifier.InputJSON(a, facts)
	if err != nil {
		return none, fmt.Errorf("mistral: %w", err)
	}
	req := map[string]any{
		"model": m.c.Model,
		"messages": []map[string]string{
			{"role": "system", "content": m.c.Instructions},
			{"role": "user", "content": string(fields)},
		},
		"max_tokens":  maxTokens,
		"temperature": 0,
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{
			"name": "decision", "strict": true, "schema": verifier.DecisionSchema(),
		}},
	}
	headers := map[string]string{}
	if m.c.APIKey != "" {
		headers["Authorization"] = "Bearer " + m.c.APIKey
	}
	var resp response
	if err := wire.Post(ctx, m.c.HTTPClient, m.url, headers, req, &resp); err != nil {
		return none, fmt.Errorf("mistral: %w", err)
	}
	if !wire.SameModel(resp.Model, m.c.Model) {
		return none, errors.New("mistral: answered by a model other than the configured one")
	}
	if len(resp.Choices) != 1 {
		return none, errors.New("mistral: expected exactly one answer")
	}
	if resp.Choices[0].FinishReason != "stop" {
		return none, errors.New("mistral: no complete answer")
	}
	text, err := contentText(resp.Choices[0].Message.Content)
	if err != nil {
		return none, fmt.Errorf("mistral: %w", err)
	}
	approve, err := verifier.ParseDecision(text)
	if err != nil {
		return none, fmt.Errorf("mistral: %w", err)
	}
	return verifier.Answer{Approve: approve, Model: resp.Model, InputTokens: resp.Usage.PromptTokens, OutputTokens: resp.Usage.CompletionTokens}, nil
}
