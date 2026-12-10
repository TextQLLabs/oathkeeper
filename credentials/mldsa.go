package credentials

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"

	"github.com/go-jose/go-jose/v3"
	"github.com/golang-jwt/jwt/v5"
)

// AlgMLDSA65 is the JOSE "alg" name that RFC 9964 registers for ML-DSA-65.
const AlgMLDSA65 = "ML-DSA-65"

const ktyAKP = "AKP"

// SigningMethodMLDSA65 signs the JWS signing input with pure ML-DSA-65 and an
// empty context, as RFC 9964 requires. Registration makes the name known to
// every jwt parser in the binary, so Verify refuses any key that is not an
// ML-DSA-65 public key.
type SigningMethodMLDSA65 struct{}

func init() {
	jwt.RegisterSigningMethod(AlgMLDSA65, func() jwt.SigningMethod { return SigningMethodMLDSA65{} })
}

func (SigningMethodMLDSA65) Alg() string { return AlgMLDSA65 }

func (SigningMethodMLDSA65) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return jwt.ErrInvalidKeyType
	}
	if err := mldsa.Verify(pub, []byte(signingString), sig, nil); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

func (SigningMethodMLDSA65) Sign(signingString string, key any) ([]byte, error) {
	priv, ok := key.(*mldsa.PrivateKey)
	if !ok || priv.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, jwt.ErrInvalidKeyType
	}
	return priv.Sign(nil, []byte(signingString), nil)
}

// akpJWK is the RFC 9964 JSON form of an ML-DSA key. priv is the 32 byte seed.
type akpJWK struct {
	Kid  string `json:"kid,omitempty"`
	Kty  string `json:"kty"`
	Alg  string `json:"alg"`
	Use  string `json:"use,omitempty"`
	Pub  string `json:"pub"`
	Priv string `json:"priv,omitempty"`
}

// decodeKeySet reads a JSON Web Key Set. go-jose rejects the whole set when
// one key has a key type it does not know, so AKP keys are parsed here and
// held in jose.JSONWebKey.Key as *mldsa.PrivateKey or *mldsa.PublicKey. Those
// two types are unknown to JSONWebKey's own methods: Public returns an empty
// key and MarshalJSON fails for them. An AKP key of another algorithm is left
// out of the set.
func decodeKeySet(r io.Reader) (jose.JSONWebKeySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return jose.JSONWebKeySet{}, err
	}

	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(raw.Keys))}
	for _, rawKey := range raw.Keys {
		var akp akpJWK
		if err := json.Unmarshal(rawKey, &akp); err == nil && akp.Kty == ktyAKP {
			if akp.Alg != AlgMLDSA65 {
				continue
			}
			key, err := akp.key()
			if err != nil {
				return jose.JSONWebKeySet{}, err
			}
			set.Keys = append(set.Keys, key)
			continue
		}

		var key jose.JSONWebKey
		if err := json.Unmarshal(rawKey, &key); err != nil {
			return jose.JSONWebKeySet{}, err
		}
		set.Keys = append(set.Keys, key)
	}
	return set, nil
}

func (k akpJWK) key() (jose.JSONWebKey, error) {
	out := jose.JSONWebKey{KeyID: k.Kid, Algorithm: k.Alg, Use: k.Use}

	pubBytes, err := base64.RawURLEncoding.DecodeString(k.Pub)
	if err != nil {
		return out, fmt.Errorf("credentials: decoding pub of ML-DSA key %q: %w", k.Kid, err)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
	if err != nil {
		return out, fmt.Errorf("credentials: reading pub of ML-DSA key %q: %w", k.Kid, err)
	}
	if k.Priv == "" {
		out.Key = pub
		return out, nil
	}

	seed, err := base64.RawURLEncoding.DecodeString(k.Priv)
	if err != nil {
		return out, fmt.Errorf("credentials: decoding priv of ML-DSA key %q: %w", k.Kid, err)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return out, fmt.Errorf("credentials: reading priv of ML-DSA key %q: %w", k.Kid, err)
	}
	if !priv.PublicKey().Equal(pub) {
		return out, fmt.Errorf("credentials: pub of ML-DSA key %q does not belong to its priv", k.Kid)
	}
	out.Key = priv
	return out, nil
}

func mldsaPublicKey(key any) (*mldsa.PublicKey, bool) {
	switch k := key.(type) {
	case *mldsa.PrivateKey:
		return k.PublicKey(), true
	case *mldsa.PublicKey:
		return k, true
	}
	return nil, false
}

// PublicJSONWebKeySet is a key set that holds public keys only and, unlike
// jose.JSONWebKeySet, can be marshalled when it holds ML-DSA keys.
type PublicJSONWebKeySet struct {
	Keys []any `json:"keys"`
}

// PublicKeySet returns the public half of every asymmetric key in sets.
func PublicKeySet(sets []jose.JSONWebKeySet) *PublicJSONWebKeySet {
	out := &PublicJSONWebKeySet{Keys: []any{}}
	for _, set := range sets {
		for _, key := range set.Keys {
			pub, ok := mldsaPublicKey(key.Key)
			if !ok {
				if p := key.Public(); p.Key != nil {
					out.Keys = append(out.Keys, p)
				}
				continue
			}
			out.Keys = append(out.Keys, akpJWK{
				Kid: key.KeyID,
				Kty: ktyAKP,
				Alg: AlgMLDSA65,
				Use: key.Use,
				Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes()),
			})
		}
	}
	return out
}
