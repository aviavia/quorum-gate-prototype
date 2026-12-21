// Package claude is the model adapter for a verifier that uses Anthropic's
// Claude. It is the only package that imports Anthropic's library, and only
// the verifier program imports it; the gate, the policy engine and the
// checker never do.
//
// The model sees the structured raw action and nothing else. Its reply is
// constrained to a fixed JSON shape. Anything other than a clean, complete
// answer from the configured model is an error, which the verifier turns
// into "no verdict".
package claude

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// DefaultModel is the tier Avi chose for verifier 1 (question 19).
const DefaultModel = "claude-haiku-5-5"

// DefaultEffort is set explicitly rather than left to the model's default.
const DefaultEffort = "medium"

// maxTokens leaves room for the model's reasoning before a very short answer.
const maxTokens = 4096

// Config is this verifier's own model configuration. The key belongs to this
// verifier alone.
type Config struct {
	APIKey string
	Model  string // empty means DefaultModel
	Effort string // empty means DefaultEffort
	// Instructions replaces verifier.Instructions when not empty.
	Instructions string
	BaseURL      string // empty means Anthropic's API; set only in tests
}

// Model asks one Claude model to judge a raw action.
type Model struct {
	client anthropic.Client
	model  string
	effort anthropic.OutputConfigEffort
	system string
}

// New checks the configuration. It makes no network call.
func New(c Config) (*Model, error) {
	if c.APIKey == "" {
		return nil, errors.New("claude: no API key")
	}
	if c.Model == "" {
		c.Model = DefaultModel
	}
	if c.Effort == "" {
		c.Effort = DefaultEffort
	}
	switch c.Effort {
	case "low", "medium", "high":
	default:
		return nil, errors.New("claude: effort must be low, medium or high")
	}
	if c.Instructions == "" {
		c.Instructions = verifier.Instructions
	}
	if len(c.Instructions) > verifier.MaxInstructionsBytes {
		return nil, errors.New("claude: instructions too long")
	}
	// One retry at most: the gate's own timeout bounds the whole call, and a
	// verifier that cannot answer in time is counted as unreachable.
	opts := []option.RequestOption{option.WithAPIKey(c.APIKey), option.WithMaxRetries(1)}
	if c.BaseURL != "" {
		opts = append(opts, option.WithBaseURL(c.BaseURL))
	}
	return &Model{
		client: anthropic.NewClient(opts...),
		model:  c.Model,
		effort: anthropic.OutputConfigEffort(c.Effort),
		system: c.Instructions,
	}, nil
}

// Judge returns true only for a complete, well-formed "approve" from the
// configured model. A decline by the model's own safeguards, a cut-off
// answer, a reply from a different model or any malformed output is an
// error. There is no fallback to another model.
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
		return none, fmt.Errorf("claude: %w", err)
	}
	resp, err := m.client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     m.model,
		MaxTokens: maxTokens,
		System:    []anthropic.TextBlockParam{{Text: m.system}},
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock(string(fields))),
		},
		OutputConfig: anthropic.OutputConfigParam{
			Effort: m.effort,
			Format: anthropic.JSONOutputFormatParam{Schema: verifier.DecisionSchema()},
		},
	})
	if err != nil {
		return none, fmt.Errorf("claude: request failed: %w", err)
	}
	if got := string(resp.Model); got != m.model && !strings.HasPrefix(got, m.model+"-") {
		return none, fmt.Errorf("claude: answered by %q, not the configured model", got)
	}
	if resp.StopReason != anthropic.StopReasonEndTurn {
		return none, fmt.Errorf("claude: no complete answer (stop reason %q)", resp.StopReason)
	}
	var text string
	n := 0
	for _, block := range resp.Content {
		if t, ok := block.AsAny().(anthropic.TextBlock); ok {
			text = t.Text
			n++
		}
	}
	if n != 1 {
		return none, errors.New("claude: expected exactly one answer")
	}
	approve, err := verifier.ParseDecision(text)
	if err != nil {
		return none, fmt.Errorf("claude: %w", err)
	}
	return verifier.Answer{
		Approve:      approve,
		Model:        string(resp.Model),
		InputTokens:  resp.Usage.InputTokens,
		OutputTokens: resp.Usage.OutputTokens,
	}, nil
}
