// Package openai is the model adapter for a verifier that uses OpenAI's
// hosted models, over plain HTTPS (the Responses API). No vendor library.
//
// The model sees the structured raw action and nothing else, and may answer
// only in the fixed JSON shape. Anything other than one clean, complete
// answer from the configured model is an error, which the verifier turns
// into "no verdict".
package openai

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
	// DefaultModel is the vendor's small general model at the time of
	// writing. Not yet confirmed by a live call.
	DefaultModel   = "gpt-6-luna"
	DefaultEffort  = "low"
	DefaultBaseURL = "https://api.openai.com"
	// maxOutputTokens covers the model's reasoning and its short answer.
	maxOutputTokens = 4096
)

// Config is this verifier's own model configuration.
type Config struct {
	APIKey       string
	Model        string // empty means DefaultModel
	Effort       string // empty means DefaultEffort
	BaseURL      string // empty means DefaultBaseURL
	Instructions string // empty means verifier.Instructions
	HTTPClient   *http.Client
}

// Model asks one OpenAI model to judge a raw action.
type Model struct {
	c   Config
	url string
}

// New checks the configuration. It makes no network call.
func New(c Config) (*Model, error) {
	if c.APIKey == "" {
		return nil, errors.New("openai: no API key")
	}
	if c.Model == "" {
		c.Model = DefaultModel
	}
	if err := wire.CheckModel(c.Model); err != nil {
		return nil, fmt.Errorf("openai: %w", err)
	}
	if c.Effort == "" {
		c.Effort = DefaultEffort
	}
	switch c.Effort {
	case "none", "low", "medium", "high":
	default:
		return nil, errors.New("openai: effort must be none, low, medium or high")
	}
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	if err := wire.CheckBaseURL(c.BaseURL); err != nil {
		return nil, fmt.Errorf("openai: %w", err)
	}
	if c.Instructions == "" {
		c.Instructions = verifier.Instructions
	}
	if len(c.Instructions) > verifier.MaxInstructionsBytes {
		return nil, errors.New("openai: instructions too long")
	}
	c.HTTPClient = wire.Client(c.HTTPClient)
	return &Model{c: c, url: strings.TrimRight(c.BaseURL, "/") + "/v1/responses"}, nil
}

type response struct {
	Model  string `json:"model"`
	Status string `json:"status"`
	Output []struct {
		Type    string `json:"type"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
	Usage struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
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
		return none, fmt.Errorf("openai: %w", err)
	}
	req := map[string]any{
		"model":             m.c.Model,
		"instructions":      m.c.Instructions,
		"input":             string(fields),
		"max_output_tokens": maxOutputTokens,
		"reasoning":         map[string]any{"effort": m.c.Effort},
		"store":             false,
		"text": map[string]any{"format": map[string]any{
			"type": "json_schema", "name": "decision", "strict": true,
			"schema": verifier.DecisionSchema(),
		}},
	}
	var resp response
	if err := wire.Post(ctx, m.c.HTTPClient, m.url, map[string]string{"Authorization": "Bearer " + m.c.APIKey}, req, &resp); err != nil {
		return none, fmt.Errorf("openai: %w", err)
	}
	if !wire.SameModel(resp.Model, m.c.Model) {
		return none, errors.New("openai: answered by a model other than the configured one")
	}
	if resp.Status != "completed" {
		return none, errors.New("openai: no complete answer")
	}
	var text string
	n := 0
	for _, item := range resp.Output {
		if item.Type != "message" {
			continue
		}
		for _, part := range item.Content {
			switch part.Type {
			case "output_text":
				text = part.Text
				n++
			default:
				// A refusal part, or anything unknown, is not an answer.
				return none, errors.New("openai: the model did not answer in the required form")
			}
		}
	}
	if n != 1 {
		return none, errors.New("openai: expected exactly one answer")
	}
	approve, err := verifier.ParseDecision(text)
	if err != nil {
		return none, fmt.Errorf("openai: %w", err)
	}
	return verifier.Answer{Approve: approve, Model: resp.Model, InputTokens: resp.Usage.InputTokens, OutputTokens: resp.Usage.OutputTokens}, nil
}
