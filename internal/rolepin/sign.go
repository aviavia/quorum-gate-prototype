package rolepin

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"

	"github.com/go-jose/go-jose/v4"
)

// Sign signs token claims with an ECDSA P-256 key (ES256), using the
// go-jose library. In the product the key lives in the enclave; here the
// function is used with a test key by the stage 1 kit.
func Sign(claims map[string]any, key *ecdsa.PrivateKey, keyID string) (string, error) {
	if key == nil || key.Curve.Params().Name != "P-256" || keyID == "" {
		return "", errors.New("a P-256 key and a key id are required")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: keyID}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	sig, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return sig.CompactSerialize()
}

// PublicKeySet is the published key file: the public half only.
func PublicKeySet(pub *ecdsa.PublicKey, keyID string) ([]byte, error) {
	if pub == nil || keyID == "" {
		return nil, errors.New("a public key and a key id are required")
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: keyID, Algorithm: string(jose.ES256), Use: "sig"}}}
	return json.MarshalIndent(set, "", "  ")
}

// Discovery is the small document AWS reads to find the key file.
func Discovery(issuer string) ([]byte, error) {
	if !issuerRe.MatchString(issuer) {
		return nil, errors.New("invalid issuer")
	}
	return json.MarshalIndent(map[string]any{
		"issuer":                                issuer,
		"jwks_uri":                              issuer + "/jwks.json",
		"claims_supported":                      []string{"aud", "exp", "iat", "iss", "jti", "nbf", "sub"},
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
	}, "", "  ")
}
