// Package awstoken checks AWS's outbound identity token (a JWT issued by
// sts:GetWebIdentityToken) as a requester's identity proof.
//
// It was written against real tokens from the question 22 live checks.
// What it relies on, all of it observed:
//
//   - The token is signed with ES384 or RS256 by keys published at the
//     issuer's JWKS address. Each AWS account has its own issuer.
//   - AWS's own fields sit under the claim "https://sts.amazonaws.com/".
//   - A single sign-on person is named by identity_store_user_id in that
//     object. AWS sets it; a requester cannot. It is absent for any other
//     session, including a role a person switched to.
//   - The requester's labels appear under request_tags, and session tags
//     under principal_tags. Both are requester-controlled and are read only
//     for the request digest.
//   - source_identity is set by whoever assumes a role. It is never read.
//
// The package does no cryptography itself. Token parsing, signature checks
// and key handling are go-jose's.
package awstoken

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/aviavia/quorum-gate-prototype/internal/identity"
)

// DigestTag is the label a requester attaches to its token request, holding
// the request digest. Requesters run:
//
//	aws sts get-web-identity-token --audience <audience> --duration-seconds 60 \
//	  --signing-algorithm ES384 --tags Key=qg_request_digest,Value=<digest>
const DigestTag = "qg_request_digest"

// MaxLifetime is the longest issue-to-expiry span accepted. AWS's shortest
// is 60 seconds and condition 4 of the accepted decision asks for it.
const MaxLifetime = 60 * time.Second

// Leeway allows for clock differences between AWS and this host.
const Leeway = 30 * time.Second

// PersonPrefix marks a requester id that names a single sign-on person.
const PersonPrefix = "aws-sso:"

// maxTokenIDBytes bounds the token id. AWS's are 36 characters.
const maxTokenIDBytes = 128

// awsNamespace is the claim under which AWS puts its own fields.
const awsNamespace = "https://sts.amazonaws.com/"

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	// The identity store's user id format, from its API reference.
	storeUserRe = regexp.MustCompile(`^([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$`)
	// A role or user. The account root is not accepted.
	principalRe = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}):(role|user)/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	allowedAlgs = []jose.SignatureAlgorithm{jose.ES384, jose.RS256}
)

// Config is everything that differs between deployments.
type Config struct {
	// Audience is the value requesters put in --audience. The gate and all
	// its verifiers use the same one.
	Audience string
	// Issuers maps each AWS account that may send requesters to that
	// account's issuer address, as returned by
	// aws iam get-outbound-web-identity-federation-info.
	Issuers map[string]string
	// HTTPClient fetches issuer keys. Nil means a default with a timeout
	// and no redirects.
	HTTPClient *http.Client
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Mechanism implements identity.Mechanism for AWS's identity token.
type Mechanism struct {
	audience string
	issuers  map[string]string // account -> issuer
	keys     map[string]*keyCache
	now      func() time.Time
}

var _ identity.Mechanism = (*Mechanism)(nil)

// New checks the configuration. Anything missing or malformed is an error,
// so a program built on it does not start.
func New(c Config) (*Mechanism, error) {
	if c.Audience == "" {
		return nil, errors.New("awstoken: no audience")
	}
	if len(c.Issuers) == 0 {
		return nil, errors.New("awstoken: no issuers")
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirect refused")
			},
		}
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	m := &Mechanism{audience: c.Audience, issuers: map[string]string{}, keys: map[string]*keyCache{}, now: now}
	for account, iss := range c.Issuers {
		if !accountRe.MatchString(account) {
			return nil, fmt.Errorf("awstoken: %q is not an account id", account)
		}
		if err := checkIssuerURL(iss); err != nil {
			return nil, fmt.Errorf("awstoken: issuer for account %s: %w", account, err)
		}
		m.issuers[account] = iss
		if _, ok := m.keys[iss]; !ok {
			m.keys[iss] = newKeyCache(iss, client, now)
		}
	}
	return m, nil
}

// checkIssuerURL accepts only a bare https origin, which is the form AWS
// issuer addresses take.
func checkIssuerURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("not a URL")
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || s != u.Scheme+"://"+u.Host {
		return errors.New("must be https://<host> with nothing after the host")
	}
	return nil
}

// awsClaims is AWS's own object inside the token. Only the fields read are
// listed. principal_tags and source_identity are deliberately absent.
type awsClaims struct {
	AWSAccount          string            `json:"aws_account"`
	PrincipalID         string            `json:"principal_id"`
	IdentityStoreUserID string            `json:"identity_store_user_id"`
	RequestTags         map[string]string `json:"request_tags"`
}

type tokenClaims struct {
	AWS awsClaims `json:"https://sts.amazonaws.com/"`
}

// Verify implements identity.Mechanism. Any error means refuse.
func (m *Mechanism) Verify(ctx context.Context, proof, digest string) (identity.Identity, error) {
	tok, err := jwt.ParseSigned(proof, allowedAlgs)
	if err != nil {
		return identity.Identity{}, errors.New("awstoken: not a signed token")
	}
	if len(tok.Headers) != 1 {
		return identity.Identity{}, errors.New("awstoken: expected one signature")
	}
	h := tok.Headers[0]
	if h.KeyID == "" {
		return identity.Identity{}, errors.New("awstoken: no key id")
	}
	if typ, ok := h.ExtraHeaders[jose.HeaderType]; ok && typ != "JWT" {
		return identity.Identity{}, errors.New("awstoken: wrong token type")
	}

	// Choose the issuer from the unverified account claim, but only among
	// configured issuers. Every claim is checked again once verified.
	var pre jwt.Claims
	var preAWS tokenClaims
	if err := tok.UnsafeClaimsWithoutVerification(&pre, &preAWS); err != nil {
		return identity.Identity{}, errors.New("awstoken: unreadable claims")
	}
	iss, ok := m.issuers[preAWS.AWS.AWSAccount]
	if !ok || pre.Issuer != iss {
		return identity.Identity{}, errors.New("awstoken: issuer not configured for this account")
	}
	key, err := m.keys[iss].get(ctx, h.KeyID)
	if err != nil {
		return identity.Identity{}, err
	}
	if key.Algorithm != h.Algorithm {
		return identity.Identity{}, errors.New("awstoken: key and token algorithms differ")
	}

	var std jwt.Claims
	var c tokenClaims
	if err := tok.Claims(key.Key, &std, &c); err != nil {
		return identity.Identity{}, errors.New("awstoken: signature refused")
	}
	now := m.now()
	if m.issuers[c.AWS.AWSAccount] != iss {
		return identity.Identity{}, errors.New("awstoken: issuer not configured for this account")
	}
	if len(std.Audience) != 1 {
		return identity.Identity{}, errors.New("awstoken: token must name exactly one audience")
	}
	if std.Expiry == nil || std.IssuedAt == nil || std.ID == "" {
		return identity.Identity{}, errors.New("awstoken: expiry, issue time and token id are required")
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: iss, AnyAudience: jwt.Audience{m.audience}, Time: now}, Leeway); err != nil {
		return identity.Identity{}, errors.New("awstoken: " + err.Error())
	}
	if lt := std.Expiry.Time().Sub(std.IssuedAt.Time()); lt <= 0 || lt > MaxLifetime {
		return identity.Identity{}, errors.New("awstoken: lifetime must be at most one minute")
	}
	if got, ok := c.AWS.RequestTags[DigestTag]; !ok || got != digest {
		return identity.Identity{}, errors.New("awstoken: not bound to this request")
	}

	// The calling principal, which must match sub and the token's account
	// whether or not a person is behind it.
	pm := principalRe.FindStringSubmatch(c.AWS.PrincipalID)
	if pm == nil || pm[1] != c.AWS.AWSAccount || std.Subject != c.AWS.PrincipalID {
		return identity.Identity{}, errors.New("awstoken: unusable principal")
	}
	if len(std.ID) > maxTokenIDBytes {
		return identity.Identity{}, errors.New("awstoken: token id too long")
	}
	// The token is named by its issuer and token id, both covered by the
	// signature, so an altered copy of the same token has the same name.
	out := identity.Identity{ID: c.AWS.PrincipalID, Expires: std.Expiry.Time(), ProofID: iss + "\n" + std.ID}
	if u := c.AWS.IdentityStoreUserID; u != "" {
		if !storeUserRe.MatchString(u) {
			return identity.Identity{}, errors.New("awstoken: malformed directory user id")
		}
		out.ID = PersonPrefix + u
		out.Person = true
	}
	return out, nil
}
