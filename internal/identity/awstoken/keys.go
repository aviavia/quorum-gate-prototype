package awstoken

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// keyTTL is how long fetched keys are used before fetching again.
	keyTTL = time.Hour
	// minRefetch limits fetches triggered by an unknown key id, so that
	// tokens naming made-up keys cannot make this process hammer AWS.
	minRefetch   = time.Minute
	maxDocBytes  = 64 << 10
	fetchTimeout = 5 * time.Second
)

// keyCache holds one issuer's signing keys.
type keyCache struct {
	issuer string
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	set     *jose.JSONWebKeySet
	fetched time.Time // last successful fetch
	tried   time.Time // last attempt, successful or not
}

func newKeyCache(issuer string, client *http.Client, now func() time.Time) *keyCache {
	return &keyCache{issuer: issuer, client: client, now: now}
}

// get returns the public signing key with this id, fetching the issuer's
// keys when they are missing, stale or do not contain it.
func (k *keyCache) get(ctx context.Context, kid string) (jose.JSONWebKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	fresh := k.set != nil && now.Sub(k.fetched) < keyTTL
	if fresh {
		if key, ok := pick(k.set, kid); ok {
			return key, nil
		}
		if now.Sub(k.tried) < minRefetch {
			return jose.JSONWebKey{}, errors.New("awstoken: unknown signing key")
		}
	} else if !k.tried.IsZero() && now.Sub(k.tried) < time.Second {
		// Missing or stale keys and a fetch moments ago, which must have
		// failed: refuse rather than retry on every request.
		return jose.JSONWebKey{}, errors.New("awstoken: issuer keys unavailable")
	}
	k.tried = now
	set, err := k.fetch(ctx)
	if err != nil {
		// Stale keys are not used: refuse until a fetch succeeds.
		return jose.JSONWebKey{}, errors.New("awstoken: issuer keys unavailable")
	}
	k.set, k.fetched = set, now
	if key, ok := pick(set, kid); ok {
		return key, nil
	}
	return jose.JSONWebKey{}, errors.New("awstoken: unknown signing key")
}

// pick returns the key with this id if it is a public signing key with a
// permitted algorithm.
func pick(set *jose.JSONWebKeySet, kid string) (jose.JSONWebKey, bool) {
	keys := set.Key(kid)
	if len(keys) != 1 {
		return jose.JSONWebKey{}, false
	}
	key := keys[0]
	if !key.Valid() || !key.IsPublic() || (key.Use != "" && key.Use != "sig") {
		return jose.JSONWebKey{}, false
	}
	for _, a := range allowedAlgs {
		if key.Algorithm == string(a) {
			return key, true
		}
	}
	return jose.JSONWebKey{}, false
}

// fetch reads the issuer's discovery document and then its key set. The
// key set must be on the issuer's own origin.
func (k *keyCache) fetch(ctx context.Context) (*jose.JSONWebKeySet, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := k.getJSON(ctx, k.issuer+"/.well-known/openid-configuration", &disc); err != nil {
		return nil, err
	}
	if disc.Issuer != k.issuer {
		return nil, errors.New("discovery document names another issuer")
	}
	ju, err := url.Parse(disc.JWKSURI)
	if err != nil || ju.Scheme+"://"+ju.Host != k.issuer || ju.User != nil {
		return nil, errors.New("key set is not on the issuer's origin")
	}
	var set jose.JSONWebKeySet
	if err := k.getJSON(ctx, ju.String(), &set); err != nil {
		return nil, err
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("empty key set")
	}
	return &set, nil
}

func (k *keyCache) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("unexpected status")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxDocBytes {
		return errors.New("document too large")
	}
	return json.Unmarshal(body, v)
}
