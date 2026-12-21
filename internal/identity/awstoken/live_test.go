package awstoken

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
)

// TestLiveToken checks a real token from AWS. It runs only with
// QG_LIVE_AWS=1, from a sandbox sign-in (AWS_PROFILE=qg-sandbox) with
// outbound identity federation switched on. Nothing is stored: the account
// and issuer are read from AWS at run time and the token is discarded.
//
//	QG_LIVE_AWS=1 go test ./internal/identity/awstoken -run TestLiveToken -v
//
// QG_LIVE_AWS_EXPECT=person (the default) or role states which kind of
// session the test is run from.
func TestLiveToken(t *testing.T) {
	if os.Getenv("QG_LIVE_AWS") != "1" {
		t.Skip("set QG_LIVE_AWS=1 to run against AWS")
	}
	expectPerson := os.Getenv("QG_LIVE_AWS_EXPECT") != "role"
	awsJSON := func(v any, args ...string) {
		t.Helper()
		out, err := exec.Command("aws", append(args, "--output", "json")...).Output()
		if err != nil {
			msg := ""
			if ee, ok := err.(*exec.ExitError); ok {
				msg = strings.TrimSpace(string(ee.Stderr))
			}
			t.Fatalf("aws %s: %v %s", args[1], err, msg)
		}
		if err := json.Unmarshal(out, v); err != nil {
			t.Fatal(err)
		}
	}
	var who struct{ Account string }
	awsJSON(&who, "sts", "get-caller-identity")
	var info struct{ IssuerIdentifier string }
	awsJSON(&info, "iam", "get-outbound-web-identity-federation-info")

	r := action.Request{
		RequesterType: action.Agent, Category: action.BackupDeletion, Operation: "backup:DeleteRecoveryPoint",
		AccountID: who.Account, Region: "us-east-1",
		ResourceARN: "arn:aws:backup:us-east-1:" + who.Account + ":recovery-point:live-check",
		Parameters:  map[string]string{"BackupVaultName": "live-check"}, TicketRef: "LIVE-1",
	}
	if expectPerson {
		r.RequesterType = action.Human
	}
	d, err := r.Digest()
	if err != nil {
		t.Fatal(err)
	}
	var tok struct{ WebIdentityToken string }
	awsJSON(&tok, "sts", "get-web-identity-token", "--audience", "quorum-gate", "--duration-seconds", "60",
		"--signing-algorithm", "ES384", "--tags", "Key="+DigestTag+",Value="+d)

	m, err := New(Config{Audience: "quorum-gate", Issuers: map[string]string{who.Account: info.IssuerIdentifier}})
	if err != nil {
		t.Fatal(err)
	}
	chk, err := identity.NewChecker(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id, err := chk.Verify(ctx, tok.WebIdentityToken, r)
	if err != nil {
		t.Fatal(err)
	}
	if id.Person != expectPerson {
		t.Fatalf("person=%v, expected %v", id.Person, expectPerson)
	}
	if expectPerson && !strings.HasPrefix(id.ID, PersonPrefix) {
		t.Fatalf("person id %q lacks %q", id.ID, PersonPrefix)
	}
	t.Logf("accepted: person=%v, expires in %s", id.Person, time.Until(id.Expires).Round(time.Second))

	// The same token is refused a second time, and for a changed request.
	if _, err := chk.Verify(ctx, tok.WebIdentityToken, r); err == nil {
		t.Fatal("replay accepted")
	}
	r2 := r
	r2.TicketRef = "LIVE-2"
	chk2, _ := identity.NewChecker(m, nil)
	if _, err := chk2.Verify(ctx, tok.WebIdentityToken, r2); err == nil {
		t.Fatal("token accepted for a different request")
	}
}
