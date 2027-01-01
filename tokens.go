package innoid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
)

const backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// LogoutToken is an OIDC back-channel logout: end the app's session
// with SessionID, or every session of Subject when SessionID is empty.
type LogoutToken struct {
	Subject   string
	SessionID string
}

type securityToken struct {
	Subject string                     `json:"sub"`
	SID     string                     `json:"sid"`
	Nonce   string                     `json:"nonce"`
	Events  map[string]json.RawMessage `json:"events"`
}

func (c *Client) verifySET(ctx context.Context, raw string) (*securityToken, error) {
	v := c.provider.Verifier(&oidc.Config{ClientID: c.cfg.ClientID, SupportedSigningAlgs: []string{oidc.ES256}})
	t, err := v.Verify(oidc.ClientContext(ctx, c.http), raw)
	if err != nil {
		return nil, err
	}
	var st securityToken
	if err := t.Claims(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

// VerifyLogoutToken checks a back-channel logout_token.
func (c *Client) VerifyLogoutToken(ctx context.Context, raw string) (*LogoutToken, error) {
	st, err := c.verifySET(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("innoid: logout_token: %w", err)
	}
	if _, ok := st.Events[backchannelEvent]; !ok || st.Nonce != "" || (st.Subject == "" && st.SID == "") {
		return nil, errors.New("innoid: logout_token: not a logout token")
	}
	return &LogoutToken{Subject: st.Subject, SessionID: st.SID}, nil
}

// BackchannelHandler serves the client's back-channel logout URI: fn ends
// the app's sessions. Inno-ID retries until it gets 200.
func (c *Client) BackchannelHandler(fn func(context.Context, LogoutToken) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		lt, err := c.VerifyLogoutToken(r.Context(), r.PostFormValue("logout_token"))
		if err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		if err := fn(r.Context(), *lt); err != nil {
			http.Error(w, "", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}
