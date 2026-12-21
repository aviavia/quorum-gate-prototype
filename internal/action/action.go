// Package action defines the structured raw action: the only description of a
// request that the policy engine and the verifiers ever see.
//
// Every field is treated as hostile input. A request is reduced to a small set
// of tightly validated fields, and any free-text explanation from the
// requester is discarded here so that it can never reach a model.
package action

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Category is one of the protected kinds of action in version one.
type Category string

const (
	BackupDeletion    Category = "backup_deletion"
	AdminRightsChange Category = "admin_rights_change"
	// KeyDestruction is destroying or disabling an encryption key.
	KeyDestruction Category = "key_destruction"
)

// Categories lists the protected kinds of action, in a fixed order.
var Categories = []Category{BackupDeletion, AdminRightsChange, KeyDestruction}

// Known reports whether c is one of the protected kinds of action.
func (c Category) Known() bool {
	for _, k := range Categories {
		if c == k {
			return true
		}
	}
	return false
}

// Scheduling the deletion of an encryption key must state its waiting
// period, so that the rules, the verifiers and AWS all see the same number.
// The limits are AWS's own.
const (
	OpScheduleKeyDeletion = "kms:ScheduleKeyDeletion"
	ParamPendingWindow    = "PendingWindowInDays"
	minPendingWindowDays  = 7
	maxPendingWindowDays  = 30
)

// RequesterType says what kind of caller asked for the action.
type RequesterType string

const (
	Human    RequesterType = "human"
	Pipeline RequesterType = "pipeline"
	Agent    RequesterType = "agent"
)

// RawAction is the structured form of a request. Field order is part of the
// fingerprint format and must not change without a new fingerprint version.
type RawAction struct {
	ID            string            `json:"id"`
	RequesterID   string            `json:"requester_id"`
	RequesterType RequesterType     `json:"requester_type"`
	Category      Category          `json:"category"`
	Operation     string            `json:"operation"`
	AccountID     string            `json:"account_id"`
	Region        string            `json:"region"`
	ResourceARN   string            `json:"resource_arn"`
	Parameters    map[string]string `json:"parameters"`
	TicketRef     string            `json:"ticket_ref"`
	RequestedAt   time.Time         `json:"requested_at"`
}

// wireRequest is what a requester may send. It has no requester name: who is
// asking comes from the requester's identity proof, never from the request.
// Justification is accepted so that callers who send one are not rejected,
// and is then dropped.
type wireRequest struct {
	RequesterType RequesterType     `json:"requester_type"`
	Category      Category          `json:"category"`
	Operation     string            `json:"operation"`
	AccountID     string            `json:"account_id"`
	Region        string            `json:"region"`
	ResourceARN   string            `json:"resource_arn"`
	Parameters    map[string]string `json:"parameters"`
	TicketRef     string            `json:"ticket_ref"`
	Justification json.RawMessage   `json:"justification"`
}

// Request is the part of an action the requester chose. It has no id, no
// time and no requester name; the gate adds those.
type Request struct {
	RequesterType RequesterType     `json:"requester_type"`
	Category      Category          `json:"category"`
	Operation     string            `json:"operation"`
	AccountID     string            `json:"account_id"`
	Region        string            `json:"region"`
	ResourceARN   string            `json:"resource_arn"`
	Parameters    map[string]string `json:"parameters"`
	TicketRef     string            `json:"ticket_ref"`
}

const (
	maxRequestBytes = 16 * 1024
	maxParameters   = 16
)

var (
	idRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	requesterRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:/+=-]{0,255}$`)
	operationRe = regexp.MustCompile(`^[a-z0-9-]{1,32}:[A-Za-z0-9]{1,64}$`)
	accountRe   = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe    = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]$`)
	arnRe       = regexp.MustCompile(`^arn:aws[a-z-]{0,16}:[a-z0-9-]{1,32}:[a-z0-9-]{0,32}:([0-9]{12})?:[A-Za-z0-9._/:+=,@-]{1,512}$`)
	paramKeyRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	paramValRe  = regexp.MustCompile(`^[A-Za-z0-9._/:+=,@-]{0,256}$`)
	ticketRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// ParseRequest reads a requester's JSON body. Unknown fields, including a
// requester name, are rejected. Any error means refuse.
func ParseRequest(body []byte) (Request, error) {
	if len(body) > maxRequestBytes {
		return Request{}, errors.New("request too large")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var w wireRequest
	if err := dec.Decode(&w); err != nil {
		return Request{}, fmt.Errorf("malformed request: %w", err)
	}
	if dec.More() {
		return Request{}, errors.New("malformed request: trailing data")
	}
	r := Request{
		RequesterType: w.RequesterType,
		Category:      w.Category,
		Operation:     w.Operation,
		AccountID:     w.AccountID,
		Region:        w.Region,
		ResourceARN:   w.ResourceARN,
		Parameters:    w.Parameters,
		TicketRef:     w.TicketRef,
	}
	if r.Parameters == nil {
		r.Parameters = map[string]string{}
	}
	return r, nil
}

// Action completes a request into a RawAction. id and now are assigned by
// the gate, and requesterID comes from the verified identity proof.
func (r Request) Action(id string, now time.Time, requesterID string) (RawAction, error) {
	a := RawAction{
		ID:            id,
		RequesterID:   requesterID,
		RequesterType: r.RequesterType,
		Category:      r.Category,
		Operation:     r.Operation,
		AccountID:     r.AccountID,
		Region:        r.Region,
		ResourceARN:   r.ResourceARN,
		Parameters:    r.Parameters,
		TicketRef:     r.TicketRef,
		RequestedAt:   now.UTC().Truncate(time.Second),
	}
	if a.Parameters == nil {
		a.Parameters = map[string]string{}
	}
	if err := a.Validate(); err != nil {
		return RawAction{}, err
	}
	return a, nil
}

// Parse is ParseRequest followed by Action.
func Parse(body []byte, id string, now time.Time, requesterID string) (RawAction, error) {
	r, err := ParseRequest(body)
	if err != nil {
		return RawAction{}, err
	}
	return r.Action(id, now, requesterID)
}

const digestDomain = "quorum-gate/request/v1\n"

// Digest is a stable SHA-256, in hex, of everything the requester chose. An
// identity proof is bound to it, so a proof obtained for one request cannot
// be used for another. The requester computes it before asking, which is why
// it leaves out the id and time the gate assigns later.
func (r Request) Digest() (string, error) {
	if r.Parameters == nil {
		r.Parameters = map[string]string{}
	}
	enc, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(digestDomain))
	h.Write(enc)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Request returns the requester-chosen part of the action, so that the gate
// and every verifier can recompute the digest an identity proof is bound to.
func (a RawAction) Request() Request {
	return Request{
		RequesterType: a.RequesterType,
		Category:      a.Category,
		Operation:     a.Operation,
		AccountID:     a.AccountID,
		Region:        a.Region,
		ResourceARN:   a.ResourceARN,
		Parameters:    a.Parameters,
		TicketRef:     a.TicketRef,
	}
}

// Validate checks every field against a strict pattern.
func (a RawAction) Validate() error {
	switch {
	case !idRe.MatchString(a.ID):
		return errors.New("invalid id")
	case !requesterRe.MatchString(a.RequesterID):
		return errors.New("invalid requester_id")
	case a.RequesterType != Human && a.RequesterType != Pipeline && a.RequesterType != Agent:
		return errors.New("invalid requester_type")
	case !a.Category.Known():
		return errors.New("invalid category")
	case !operationRe.MatchString(a.Operation):
		return errors.New("invalid operation")
	case !accountRe.MatchString(a.AccountID):
		return errors.New("invalid account_id")
	case !regionRe.MatchString(a.Region):
		return errors.New("invalid region")
	case !arnRe.MatchString(a.ResourceARN):
		return errors.New("invalid resource_arn")
	case !targetInAccount(a.ResourceARN, a.AccountID):
		return errors.New("resource_arn is in another account")
	case a.TicketRef != "" && !ticketRe.MatchString(a.TicketRef):
		return errors.New("invalid ticket_ref")
	case a.RequestedAt.IsZero():
		return errors.New("invalid requested_at")
	case len(a.Parameters) > maxParameters:
		return errors.New("too many parameters")
	}
	for k, v := range a.Parameters {
		if !paramKeyRe.MatchString(k) {
			return errors.New("invalid parameter name")
		}
		if !paramValRe.MatchString(v) {
			return fmt.Errorf("invalid value for parameter %s", k)
		}
	}
	if a.Operation == OpScheduleKeyDeletion && !validPendingWindow(a.Parameters[ParamPendingWindow]) {
		return errors.New("key deletion must state a waiting period of 7 to 30 days")
	}
	return nil
}

// validPendingWindow accepts a plain whole number of days within AWS's
// limits: no sign, no spaces, no leading zero.
func validPendingWindow(v string) bool {
	if len(v) == 0 || len(v) > 2 || v[0] == '0' {
		return false
	}
	n := 0
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= minPendingWindowDays && n <= maxPendingWindowDays
}

// targetInAccount reports whether the target's own account, when its ARN
// names one, is the account the request states. A request that says one
// account and aims at another is refused here, by fixed code, so that it
// never depends on a model noticing.
func targetInAccount(arn, account string) bool {
	m := arnRe.FindStringSubmatch(arn)
	return m != nil && (m[1] == "" || m[1] == account)
}

// fingerprintDomain separates these hashes from any other use of SHA-256 and
// versions the encoding.
const fingerprintDomain = "quorum-gate/raw-action/v1\n"

// Fingerprint returns a stable SHA-256 hash of the action, hex encoded. It is
// what verifiers sign and what the decision log stores.
func (a RawAction) Fingerprint() (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	if a.Parameters == nil {
		a.Parameters = map[string]string{}
	}
	a.RequestedAt = a.RequestedAt.UTC().Truncate(time.Second)
	// encoding/json writes struct fields in declaration order and map keys
	// sorted, so this encoding is deterministic.
	enc, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(fingerprintDomain))
	h.Write(enc)
	return hex.EncodeToString(h.Sum(nil)), nil
}
