// Package groq is the model adapter for a verifier that uses a model hosted
// by Groq, over plain HTTPS (Groq's OpenAI-compatible chat completions). No
// vendor library.
//
// Groq hosts other companies' models. Who made the model, not Groq, is what
// counts for independence; the benchmark records that separately.
//
// Anything other than one clean, complete answer from the configured model
// is an error, which the verifier turns into "no verdict".
package groq

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/wire"
)

const (
	// DefaultModel is Alibaba's Qwen model as Groq names it. Not yet
	// confirmed by a live call.
	DefaultModel   = "qwen/qwen3.8-27b"
	DefaultBaseURL = "https://api.groq.com/openai/v1"
	// maxTokens covers the model's reasoning as well as the short answer.
	// Groq counts it against the free plan's tokens per minute, so it is
	// kept modest: at 4096, a third request within a minute was refused
	// with HTTP 429 (found live in stage 5). Live answers used 6 tokens.
	maxTokens = 1024
)

// answerFormat is added to the instructions. JSON mode, which Groq offers
// on every model, makes the answer one JSON object but does not give the
// model the shape, so the instructions state it. The answer is still parsed
// strictly.
const answerFormat = `Reply with exactly one JSON object and nothing else: {"decision":"approve"} or {"decision":"refuse"}.`

// Efforts Groq accepts for its reasoning models. Empty sends none.
var efforts = map[string]bool{"": true, "none": true, "default": true, "low": true, "medium": true, "high": true}

// Config is this verifier's own model configuration.
type Config struct {
	APIKey       string
	Model        string // empty means DefaultModel
	Effort       string // empty sends no reasoning effort
	BaseURL      string // empty means DefaultBaseURL
	Instructions string // empty means verifier.Instructions
	HTTPClient   *http.Client
}

// Model asks one Groq-hosted model to judge a raw action.
type Model struct {
	c   Config
	url string
}

// New checks the configuration. It makes no network call.
func New(c Config) (*Model, error) {
	if c.APIKey == "" {
		return nil, errors.New("groq: no API key")
	}
	if c.Model == "" {
		c.Model = DefaultModel
	}
	if err := wire.CheckModel(c.Model); err != nil {
		return nil, fmt.Errorf("groq: %w", err)
	}
	if !efforts[c.Effort] {
		return nil, errors.New("groq: unknown reasoning effort")
	}
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	if err := wire.CheckBaseURL(c.BaseURL); err != nil {
		return nil, fmt.Errorf("groq: %w", err)
	}
	if c.Instructions == "" {
		c.Instructions = verifier.Instructions
	}
	if len(c.Instructions) > verifier.MaxInstructionsBytes {
		return nil, errors.New("groq: instructions too long")
	}
	c.HTTPClient = wire.Client(c.HTTPClient)
	return &Model{c: c, url: strings.TrimRight(c.BaseURL, "/") + "/chat/completions"}, nil
}

type response struct {
	Model   string `json:"model"`
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			// Content must be a plain string. The model's reasoning, if
			// Groq returns it, is in a separate field that is not read.
			Content *string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
	} `json:"usage"`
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
		return none, fmt.Errorf("groq: %w", err)
	}
	req := map[string]any{
		"model": m.c.Model,
		"messages": []map[string]string{
			{"role": "system", "content": m.c.Instructions + "\n\n" + answerFormat},
			{"role": "user", "content": string(fields)},
		},
		"max_completion_tokens": maxTokens,
		"temperature":           0,
		"response_format":       map[string]string{"type": "json_object"},
	}
	if m.c.Effort != "" {
		req["reasoning_effort"] = m.c.Effort
	}
	var resp response
	if err := wire.Post(ctx, m.c.HTTPClient, m.url, map[string]string{"Authorization": "Bearer " + m.c.APIKey}, req, &resp); err != nil {
		return none, fmt.Errorf("groq: %w", err)
	}
	if resp.Model != m.c.Model {
		return none, errors.New("groq: answered by a model other than the configured one")
	}
	if len(resp.Choices) != 1 {
		return none, errors.New("groq: expected exactly one answer")
	}
	if resp.Choices[0].FinishReason != "stop" {
		return none, errors.New("groq: no complete answer")
	}
	if resp.Choices[0].Message.Content == nil {
		return none, errors.New("groq: no answer text")
	}
	approve, err := verifier.ParseDecision(*resp.Choices[0].Message.Content)
	if err != nil {
		return none, fmt.Errorf("groq: %w", err)
	}
	return verifier.Answer{Approve: approve, Model: resp.Model, InputTokens: resp.Usage.PromptTokens, OutputTokens: resp.Usage.CompletionTokens}, nil
}
