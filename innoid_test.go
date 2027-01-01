package innoid

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// fakeID is a tiny Inno-ID: discovery, JWKS and token endpoint.
type fakeID struct {
	srv   *httptest.Server
	key   *ecdsa.PrivateKey
	nonce string
}

func newFake(t *testing.T) *fakeID {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeID{key: key}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	iss := f.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/oauth/token",
			"jwks_uri": iss + "/keys", "userinfo_endpoint": iss + "/userinfo", "end_session_endpoint": iss + "/end_session",
			"revocation_endpoint": iss + "/revoke", "id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("code_verifier") == "" || r.PostForm.Get("code") != "good" {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at", "refresh_token": "rt", "token_type": "Bearer", "expires_in": 900,
			"id_token": f.sign(t, map[string]any{
				"sub": "u1", "sid": "s1", "nonce": f.nonce, "name": "Aziz",
			}),
		})
	})
	return f
}

func (f *fakeID) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	now := time.Now().Unix()
	base := map[string]any{"iss": f.srv.URL, "aud": "my-app", "iat": now, "exp": now + 300}
	for k, v := range claims {
		base[k] = v
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: f.key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(base)
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := obj.CompactSerialize()
	return s
}

func client(t *testing.T, f *fakeID) *Client {
	t.Helper()
	c, err := New(context.Background(), Config{
		Issuer: f.srv.URL, ClientID: "my-app", ClientSecret: "secret", RedirectURL: "https://my-app.test/cb",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignInWithPKCE(t *testing.T) {
	f := newFake(t)
	c := client(t, f)
	target, p := c.AuthURL(WithLocale("uz"))
	u, _ := url.Parse(target)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("scope") != "openid profile email" || q.Get("ui_locales") != "uz" {
		t.Fatalf("auth url = %s", target)
	}
	f.nonce = p.Nonce

	if _, _, err := c.Exchange(context.Background(), url.Values{"code": {"good"}, "state": {"other"}}, p); err != ErrState {
		t.Fatalf("state: %v", err)
	}
	tok, cl, err := c.Exchange(context.Background(), url.Values{"code": {"good"}, "state": {p.State}}, p)
	if err != nil {
		t.Fatal(err)
	}
	if tok.RefreshToken != "rt" || cl.Subject != "u1" || cl.Name != "Aziz" {
		t.Fatalf("tokens %+v claims %+v", tok, cl)
	}

	f.nonce = "someone-else"
	if _, _, err := c.Exchange(context.Background(), url.Values{"code": {"good"}, "state": {p.State}}, p); err == nil {
		t.Fatal("a foreign nonce passed")
	}
	if _, _, err := c.Exchange(context.Background(), url.Values{"error": {"login_required"}}, p); err == nil {
		t.Fatal("callback error passed")
	}
}

func TestLogoutToken(t *testing.T) {
	f := newFake(t)
	c := client(t, f)
	ctx := context.Background()

	lt, err := c.VerifyLogoutToken(ctx, f.sign(t, map[string]any{
		"sub": "u1", "sid": "s1", "events": map[string]any{backchannelEvent: map[string]any{}},
	}))
	if err != nil || lt.SessionID != "s1" {
		t.Fatalf("logout token: %v %+v", err, lt)
	}
	if _, err := c.VerifyLogoutToken(ctx, f.sign(t, map[string]any{"sub": "u1", "nonce": "x", "events": map[string]any{backchannelEvent: map[string]any{}}})); err == nil {
		t.Fatal("an ID token passed as a logout token")
	}
	// A foreign key is refused.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.key = other
	if _, err := c.VerifyLogoutToken(ctx, f.sign(t, map[string]any{"sub": "u1", "events": map[string]any{backchannelEvent: map[string]any{}}})); err == nil {
		t.Fatal("a token from another key passed")
	}
}

func TestBeginAndFinishUseACookie(t *testing.T) {
	f := newFake(t)
	c := client(t, f)
	rec := httptest.NewRecorder()
	c.Begin(rec, httptest.NewRequest("GET", "/login", nil), "/deals")
	loc, _ := url.Parse(rec.Header().Get("Location"))
	ck := rec.Result().Cookies()[0]

	req := httptest.NewRequest("GET", "/cb?code=good&state="+loc.Query().Get("state"), nil)
	req.AddCookie(ck)
	f.nonce = loc.Query().Get("nonce")
	_, cl, next, err := c.Finish(httptest.NewRecorder(), req)
	if err != nil || cl.Subject != "u1" || next != "/deals" {
		t.Fatalf("finish: %v %+v %s", err, cl, next)
	}
}
