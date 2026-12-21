package simulator

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"regexp"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/identity/awstoken"
)

// AWSProofs obtains AWS's identity token through the AWS command line tool,
// exactly as a requester is told to. It uses whatever sign-in the
// environment provides (for example AWS_PROFILE) and stores nothing.
type AWSProofs struct {
	// Audience must match the gate's and the verifiers' setting.
	Audience string
	// Region selects the regional sign-in service address, which the token
	// request needs.
	Region string
	// Command is the AWS tool to run. Empty means "aws".
	Command string
}

var (
	digestRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	audienceRe = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
)

// Proof implements ProofSource. The arguments are passed as a list, never
// through a shell, and each is checked first.
func (p AWSProofs) Proof(ctx context.Context, digest string) (string, error) {
	if !digestRe.MatchString(digest) {
		return "", errors.New("bad request digest")
	}
	if !audienceRe.MatchString(p.Audience) || !regionRe.MatchString(p.Region) {
		return "", errors.New("bad audience or region")
	}
	name := p.Command
	if name == "" {
		name = "aws"
	}
	out, err := exec.CommandContext(ctx, name, "sts", "get-web-identity-token",
		"--region", p.Region,
		"--audience", p.Audience,
		"--duration-seconds", "60",
		"--signing-algorithm", "ES384",
		"--tags", "Key="+awstoken.DigestTag+",Value="+digest,
		"--output", "json").Output()
	if err != nil {
		msg := "the AWS tool failed"
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if line := firstLine(string(ee.Stderr)); line != "" {
				msg += ": " + line
			}
		}
		return "", errors.New(msg)
	}
	var tok struct{ WebIdentityToken string }
	if err := json.Unmarshal(out, &tok); err != nil || tok.WebIdentityToken == "" {
		return "", errors.New("the AWS tool returned no token")
	}
	return tok.WebIdentityToken, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
