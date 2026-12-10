package credentials_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "github.com/ory/oathkeeper/credentials"
	"github.com/ory/oathkeeper/internal"
	"github.com/ory/oathkeeper/x"
)

type rfc9964Vector struct {
	JWK          map[string]string `json:"jwk"`
	JWS          string            `json:"jws"`
	RawPublicKey string            `json:"raw_public_key"`
}

func loadRFC9964Vector(t *testing.T) rfc9964Vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/rfc9964-mldsa65.json")
	require.NoError(t, err)
	var v rfc9964Vector
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func writeJWKS(t *testing.T, keys ...map[string]string) *url.URL {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "jwks.json")
	require.NoError(t, os.WriteFile(path, body, 0o600))
	return x.ParseURLOrPanic("file://" + path)
}

func withUse(key map[string]string, private bool) map[string]string {
	out := map[string]string{"use": "sig"}
	for k, v := range key {
		if k == "priv" && !private {
			continue
		}
		out[k] = v
	}
	return out
}

func TestMLDSA65(t *testing.T) {
	vector := loadRFC9964Vector(t)
	kid := vector.JWK["kid"]
	ed25519Key := map[string]string{
		"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "ed",
		"x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
		"d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
	}

	t.Run("verifies the RFC 9964 example signature", func(t *testing.T) {
		reg := internal.NewRegistry(t)
		location := writeJWKS(t, withUse(vector.JWK, false))
		key, err := reg.CredentialsFetcher().ResolveKey(context.Background(), []url.URL{*location}, kid, "sig")
		require.NoError(t, err)

		rawPub, err := hex.DecodeString(vector.RawPublicKey)
		require.NoError(t, err)
		pub, ok := key.Key.(interface{ Bytes() []byte })
		require.True(t, ok)
		assert.Equal(t, rawPub, pub.Bytes())

		parts := strings.Split(vector.JWS, ".")
		require.Len(t, parts, 3)
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		require.NoError(t, err)
		signingInput := parts[0] + "." + parts[1]
		require.NoError(t, SigningMethodMLDSA65{}.Verify(signingInput, sig, key.Key))

		sig[0] ^= 1
		require.ErrorIs(t, SigningMethodMLDSA65{}.Verify(signingInput, sig, key.Key), jwt.ErrSignatureInvalid)
	})

	t.Run("signs with a private key and verifies with the public key", func(t *testing.T) {
		reg := internal.NewRegistry(t)
		private := writeJWKS(t, withUse(vector.JWK, true))
		public := writeJWKS(t, withUse(vector.JWK, false), ed25519Key)

		now := time.Now()
		token, err := NewSignerDefault(reg).Sign(context.Background(), private, jwt.MapClaims{
			"sub": "member", "iss": "oathkeeper", "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(),
		})
		require.NoError(t, err)

		header, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
		require.NoError(t, err)
		assert.JSONEq(t, `{"alg":"ML-DSA-65","kid":"`+kid+`","typ":"JWT"}`, string(header))

		verifier := NewVerifierDefault(reg)
		for _, location := range []*url.URL{public, private} {
			parsed, err := verifier.Verify(context.Background(), token, &ValidationContext{
				Algorithms: []string{AlgMLDSA65},
				Issuers:    []string{"oathkeeper"},
				KeyURLs:    []url.URL{*location},
			})
			require.NoError(t, err)
			assert.Equal(t, "member", parsed.Claims.(jwt.MapClaims)["sub"])
		}

		_, err = verifier.Verify(context.Background(), token, &ValidationContext{
			Algorithms: []string{"EdDSA"},
			KeyURLs:    []url.URL{*public},
		})
		require.Error(t, err, "an algorithm that is not allowed is refused")

		parts := strings.Split(token, ".")
		_, err = verifier.Verify(context.Background(), parts[0]+"."+parts[1]+".AAAA", &ValidationContext{
			Algorithms: []string{AlgMLDSA65},
			KeyURLs:    []url.URL{*public},
		})
		require.Error(t, err, "an altered signature is refused")
	})

	t.Run("refuses a token whose algorithm differs from its key", func(t *testing.T) {
		reg := internal.NewRegistry(t)
		edAsMLDSA := map[string]string{}
		for k, v := range ed25519Key {
			edAsMLDSA[k] = v
		}
		edAsMLDSA["kid"] = kid
		mixed := writeJWKS(t, edAsMLDSA)

		edToken, err := NewSignerDefault(reg).Sign(context.Background(), mixed, jwt.MapClaims{"exp": time.Now().Add(time.Minute).Unix()})
		require.NoError(t, err)

		_, err = NewVerifierDefault(reg).Verify(context.Background(), edToken, &ValidationContext{
			Algorithms: []string{"EdDSA", AlgMLDSA65},
			KeyURLs:    []url.URL{*writeJWKS(t, withUse(vector.JWK, false))},
		})
		require.Error(t, err)
	})

	t.Run("verifies EdDSA from a set that also holds an ML-DSA key", func(t *testing.T) {
		reg := internal.NewRegistry(t)
		location := writeJWKS(t, withUse(vector.JWK, false), ed25519Key)

		token, err := NewSignerDefault(reg).Sign(context.Background(), writeJWKS(t, ed25519Key), jwt.MapClaims{"exp": time.Now().Add(time.Minute).Unix()})
		require.NoError(t, err)

		_, err = NewVerifierDefault(reg).Verify(context.Background(), token, &ValidationContext{
			Algorithms: []string{"EdDSA"},
			KeyURLs:    []url.URL{*location},
		})
		require.NoError(t, err)
	})

	t.Run("leaves out an AKP key of another algorithm", func(t *testing.T) {
		reg := internal.NewRegistry(t)
		other := map[string]string{"kty": "AKP", "alg": "ML-DSA-87", "kid": "other", "use": "sig", "pub": "AAAA"}
		sets, err := reg.CredentialsFetcher().ResolveSets(context.Background(), []url.URL{*writeJWKS(t, other, ed25519Key)})
		require.NoError(t, err)
		require.Len(t, sets, 1)
		require.Len(t, sets[0].Keys, 1)
		assert.Equal(t, "ed", sets[0].Keys[0].KeyID)
	})

	t.Run("refuses a set with a malformed ML-DSA-65 key", func(t *testing.T) {
		for name, key := range map[string]map[string]string{
			"short pub":  {"kty": "AKP", "alg": AlgMLDSA65, "kid": "k", "pub": "AAAA"},
			"short priv": {"kty": "AKP", "alg": AlgMLDSA65, "kid": "k", "pub": vector.JWK["pub"], "priv": "AAAA"},
			"pub of another priv": {
				"kty": "AKP", "alg": AlgMLDSA65, "kid": "k", "pub": vector.JWK["pub"],
				"priv": base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 1)),
			},
		} {
			t.Run(name, func(t *testing.T) {
				reg := internal.NewRegistry(t)
				_, err := reg.CredentialsFetcher().ResolveKey(context.Background(), []url.URL{*writeJWKS(t, key)}, "k", "")
				require.Error(t, err)
			})
		}
	})

	t.Run("publishes the public key only", func(t *testing.T) {
		reg := internal.NewRegistry(t)
		sets, err := reg.CredentialsFetcher().ResolveSets(context.Background(), []url.URL{*writeJWKS(t, withUse(vector.JWK, true), ed25519Key)})
		require.NoError(t, err)

		body, err := json.Marshal(PublicKeySet(sets))
		require.NoError(t, err)
		var published struct {
			Keys []map[string]string `json:"keys"`
		}
		require.NoError(t, json.Unmarshal(body, &published))
		require.Len(t, published.Keys, 2)
		assert.Equal(t, withUse(vector.JWK, false), published.Keys[0])
		assert.NotContains(t, published.Keys[1], "d")

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
		t.Cleanup(srv.Close)
		key, err := reg.CredentialsFetcher().ResolveKey(context.Background(), []url.URL{*x.ParseURLOrPanic(srv.URL)}, kid, "sig")
		require.NoError(t, err, "the published set can be read back")
		assert.Equal(t, AlgMLDSA65, key.Algorithm)
	})
}
