package main

import (
	"context"
	"errors"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/mdlayher/vsock"

	"github.com/aviavia/quorum-gate-prototype/internal/awsconn"
	"github.com/aviavia/quorum-gate-prototype/internal/checker"
	"github.com/aviavia/quorum-gate-prototype/internal/gate"
)

var (
	// Go's patterns allow at most 1000 repeats, so the length is checked
	// apart (found live in stage 5: the gate did not start).
	base64Re = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]$`)
)

// executor builds what performs approved actions in enforce mode: the AWS
// connector, which asks the checker in its enclave for each token.
//
// The gate holds none of the checker's settings. If the role name or the
// accounts here differ from what the checker's image holds, the checker or
// AWS refuses, and nothing is performed.
func executor(ctx context.Context) (gate.Executor, error) {
	role := os.Getenv("QG_GATE_ROLE_NAME")
	accounts := strings.Split(os.Getenv("QG_GATE_ACCOUNTS"), ",")
	kmsKey := os.Getenv("QG_GATE_SIGNING_KMS_KEY_ID")
	region := os.Getenv("QG_GATE_SIGNING_KEY_REGION")
	blobPath := os.Getenv("QG_GATE_SIGNING_KEY_BLOB_PATH")
	if role == "" || accounts[0] == "" || kmsKey == "" || blobPath == "" || !regionRe.MatchString(region) {
		return nil, errors.New("enforce mode needs QG_GATE_ROLE_NAME, QG_GATE_ACCOUNTS, QG_GATE_SIGNING_KMS_KEY_ID, QG_GATE_SIGNING_KEY_REGION and QG_GATE_SIGNING_KEY_BLOB_PATH")
	}
	cid := uint64(16)
	if s := os.Getenv("QG_GATE_CHECKER_CID"); s != "" {
		var err error
		if cid, err = strconv.ParseUint(s, 10, 32); err != nil || cid < 4 {
			return nil, errors.New("QG_GATE_CHECKER_CID must be the enclave's address, 4 or above")
		}
	}
	// The stored signing key is encrypted; only the measured enclave image
	// can open it. It is not a secret on this server.
	raw, err := os.ReadFile(blobPath)
	if err != nil {
		return nil, errors.New("cannot read the stored signing key")
	}
	blob := strings.TrimSpace(string(raw))
	if len(blob) < 16 || len(blob) > 8192 || !base64Re.MatchString(blob) {
		return nil, errors.New("the stored signing key is not base64")
	}
	sdk, err := awsconn.NewSDK(ctx)
	if err != nil {
		return nil, err
	}
	client := &checker.Client{
		Dial: func(context.Context) (net.Conn, error) { return vsock.Dial(uint32(cid), checker.Port, nil) },
		Key: func(ctx context.Context) (checker.KeyRequest, error) {
			id, secret, token, err := sdk.Credentials(ctx)
			if err != nil {
				return checker.KeyRequest{}, err
			}
			return checker.KeyRequest{Region: region, AccessKeyID: id, SecretAccessKey: secret, SessionToken: token, KMSKeyID: kmsKey, Ciphertext: blob}, nil
		},
	}
	return awsconn.New(awsconn.Config{Signer: client, AWS: sdk, RoleName: role, Accounts: accounts,
		CheckerRefused: func(err error) bool { return errors.Is(err, checker.ErrRefused) }})
}
