// Package gemini is the model adapter for a verifier that uses Google's
// hosted Gemini models, over plain HTTPS (generateContent). No vendor
// library.
//
// Anything other than one clean, complete answer from the configured model
// is an error, which the verifier turns into "no verdict".
package gemini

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
	DefaultModel    = "gemini-3.5-flash-lite"
	DefaultBaseURL  = "https://generativelanguage.googleapis.com"
	maxOutputTokens = 4096
)

// Config is this verifier's own model configuration.
type Config struct {
	APIKey       string
	Model        string // empty means DefaultModel
	BaseURL      string // empty means DefaultBaseURL
	Instructions string // empty means verifier.Instructions
	HTTPClient   *http.Client
}

// Model asks one Gemini model to judge a raw action.
type Model struct {
	c   Config
	url string
}

// New checks the configuration. It makes no network call.
func New(c Config) (*Model, error) {
	if c.APIKey == "" {
		return nil, errors.New("gemini: no API key")
	}
	if c.Model == "" {
		c.Model = DefaultModel
	}
	// The name goes into the URL path, so no slash is allowed here.
	if err := wire.CheckModel(c.Model); err != nil || strings.Contains(c.Model, "/") {
		return nil, errors.New("gemini: invalid model name")
	}
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	if err := wire.CheckBaseURL(c.BaseURL); err != nil {
		return nil, fmt.Errorf("gemini: %w", err)
	}
	if c.Instructions == "" {
		c.Instructions = verifier.Instructions
	}
	if len(c.Instructions) > verifier.MaxInstructionsBytes {
		return nil, errors.New("gemini: instructions too long")
	}
	c.HTTPClient = wire.Client(c.HTTPClient)
	return &Model{c: c, url: strings.TrimRight(c.BaseURL, "/") + "/v1beta/models/" + c.Model + ":generateContent"}, nil
}

type response struct {
	ModelVersion string `json:"modelVersion"`
	Candidates   []struct {
		FinishReason string `json:"finishReason"`
		Content      struct {
			Parts []struct {
				Text    *string `json:"text"`
				Thought bool    `json:"thought"`
			} `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	UsageMetadata struct {
		PromptTokenCount     int64 `json:"promptTokenCount"`
		CandidatesTokenCount int64 `json:"candidatesTokenCount"`
		ThoughtsTokenCount   int64 `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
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
		return none, fmt.Errorf("gemini: %w", err)
	}
	// This vendor's schema dialect has no additionalProperties; the answer
	// is still parsed strictly here.
	schema := verifier.DecisionSchema()
	delete(schema, "additionalProperties")
	req := map[string]any{
		"systemInstruction": map[string]any{"parts": []map[string]string{{"text": m.c.Instructions}}},
		"contents":          []map[string]any{{"role": "user", "parts": []map[string]string{{"text": string(fields)}}}},
		"generationConfig": map[string]any{
			"maxOutputTokens":    maxOutputTokens,
			"temperature":        0,
			"responseMimeType":   "application/json",
			"responseJsonSchema": schema,
		},
	}
	var resp response
	if err := wire.Post(ctx, m.c.HTTPClient, m.url, map[string]string{"x-goog-api-key": m.c.APIKey}, req, &resp); err != nil {
		return none, fmt.Errorf("gemini: %w", err)
	}
	if !wire.SameModel(resp.ModelVersion, m.c.Model) {
		return none, errors.New("gemini: answered by a model other than the configured one")
	}
	// A blocked request comes back with no candidate at all.
	if len(resp.Candidates) != 1 {
		return none, errors.New("gemini: expected exactly one answer")
	}
	if resp.Candidates[0].FinishReason != "STOP" {
		return none, errors.New("gemini: no complete answer")
	}
	var text string
	n := 0
	for _, p := range resp.Candidates[0].Content.Parts {
		if p.Thought {
			continue
		}
		if p.Text == nil {
			return none, errors.New("gemini: the model did not answer in the required form")
		}
		text = *p.Text
		n++
	}
	if n != 1 {
		return none, errors.New("gemini: expected exactly one answer")
	}
	approve, err := verifier.ParseDecision(text)
	if err != nil {
		return none, fmt.Errorf("gemini: %w", err)
	}
	u := resp.UsageMetadata
	return verifier.Answer{Approve: approve, Model: resp.ModelVersion, InputTokens: u.PromptTokenCount, OutputTokens: u.CandidatesTokenCount + u.ThoughtsTokenCount}, nil
}
