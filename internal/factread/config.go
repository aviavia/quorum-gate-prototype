package factread

import (
	"context"
	"crypto/ed25519"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/record"
)

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	envs      = map[string]bool{"prod": true, "staging": true, "dev": true, "test": true}
)

// FromEnv builds the fact reader a program is configured for, from
// <prefix>_FACTS and <prefix>_ACCOUNT_ENVIRONMENTS.
//
// <prefix>_FACTS must be stated: "aws" for a reader that uses the program's
// own read-only AWS rights, or "none". With "none" the source is nil: the
// program has no facts, and every rule that needs one refuses. There is no
// default, so that running without facts is a choice someone made.
//
// <prefix>_ACCOUNT_ENVIRONMENTS is optional: "account=environment" pairs,
// comma separated, each environment one of prod, staging, dev, test.
func FromEnv(ctx context.Context, getenv func(string) string, prefix string) (facts.Source, error) {
	environments := map[string]string{}
	if list := getenv(prefix + "_ACCOUNT_ENVIRONMENTS"); list != "" {
		for _, pair := range strings.Split(list, ",") {
			account, env, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if !ok || !accountRe.MatchString(account) || !envs[env] {
				return nil, errors.New(prefix + "_ACCOUNT_ENVIRONMENTS must be pairs like 111122223333=prod, with prod, staging, dev or test")
			}
			environments[account] = env
		}
	}
	switch getenv(prefix + "_FACTS") {
	case "none":
		return nil, nil
	case "aws":
		sdk, err := NewSDK(ctx)
		if err != nil {
			return nil, err
		}
		return &Reader{API: sdk, Environments: environments, Started: time.Now()}, nil
	}
	return nil, errors.New(prefix + `_FACTS must be "aws" or "none"`)
}

// AttachRecord gives a reader built by FromEnv its stored record, kept in
// dir and signed with the verifier's own key. With an empty dir it does
// nothing: the reader then keeps its record in memory only. It returns one
// line for the log saying what was found; a record that did not verify is
// reported there, and is worth an alarm.
func AttachRecord(src facts.Source, dir string, key ed25519.PrivateKey) (status string, err error) {
	if dir == "" {
		return "record: none configured; this verifier's record of requests is kept in memory only and is lost at every restart", nil
	}
	r, ok := src.(*Reader)
	if !ok {
		return "", errors.New("a stored record needs a fact reader: set the FACTS setting to aws")
	}
	store, status, err := record.Open(dir, key, time.Now())
	if err != nil {
		return "", err
	}
	r.Store = store
	return status, nil
}
