// Package awscli runs AWS's command line tool for the setup program.
package awscli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

// CLI runs the tool. Arguments are passed as a list, never through a
// shell. A session's credentials are given to the one child process
// through its environment and are not stored.
type CLI struct{}

func (CLI) Run(ctx context.Context, creds *stage1.Creds, args ...string) ([]byte, string, error) {
	cmd := exec.CommandContext(ctx, "aws", append(args, "--output", "json", "--no-cli-pager")...)
	if creds != nil {
		var env []string
		for _, e := range os.Environ() {
			// The session must act as itself, not as the operator.
			if strings.HasPrefix(e, "AWS_PROFILE=") || strings.HasPrefix(e, "AWS_DEFAULT_PROFILE=") ||
				strings.HasPrefix(e, "AWS_ACCESS_KEY_ID=") || strings.HasPrefix(e, "AWS_SECRET_ACCESS_KEY=") || strings.HasPrefix(e, "AWS_SESSION_TOKEN=") {
				continue
			}
			env = append(env, e)
		}
		cmd.Env = append(env, "AWS_ACCESS_KEY_ID="+creds.KeyID, "AWS_SECRET_ACCESS_KEY="+creds.Secret, "AWS_SESSION_TOKEN="+creds.Token)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return out, stderr.String(), err
}
