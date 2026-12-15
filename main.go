package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"
	"gopkg.in/yaml.v3"
)

const (
	sessionCookieName = "ag_session"
	sessionTTL        = 7 * 24 * time.Hour
	stateTTL          = 10 * time.Minute
)

type Config struct {
	Tenants []TenantConfig `yaml:"tenants"`
}

type TenantConfig struct {
	Name         string   `yaml:"name"`
	Hosts        []string `yaml:"hosts"`
	Issuer       string   `yaml:"issuer"`
	CallbackURL  string   `yaml:"callbackURL"`
	CookieDomain string   `yaml:"cookieDomain"`
	ClientID     string   `yaml:"clientID"`
	ClientSecret string   `yaml:"clientSecret,omitempty"`
	ProjectID    string   `yaml:"projectID,omitempty"`
	Scopes       []string `yaml:"scopes"`
}

type Session struct {
	Tenant       string    `json:"tenant"`
	UserID       string    `json:"user_id"`
	OrgID        string    `json:"org_id"`
	Email        string    `json:"email"`
	Roles        string    `json:"roles"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	IDToken      string    `json:"id_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type AuthState struct {
	Tenant       string `json:"tenant"`
	RedirectURL  string `json:"redirect_url"`
	CodeVerifier string `json:"code_verifier"`
}

type tenantRuntime struct {
	cfg      TenantConfig
	mu       sync.Mutex
	provider *oidc.Provider
	oauthCfg *oauth2.Config
}

func (tr *tenantRuntime) ensureOIDC(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.provider != nil {
		return tr.provider, tr.oauthCfg, nil
	}
	p, err := oidc.NewProvider(ctx, tr.cfg.Issuer)
	if err != nil {
		return nil, nil, err
	}
	scopes := tr.cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email", "offline_access"}
	}
	tr.provider = p
	tr.oauthCfg = &oauth2.Config{
		ClientID:     tr.cfg.ClientID,
		ClientSecret: tr.cfg.ClientSecret,
		RedirectURL:  tr.cfg.CallbackURL,
		Endpoint:     p.Endpoint(),
		Scopes:       scopes,
	}
	return tr.provider, tr.oauthCfg, nil
}

type Gateway struct {
	tenants      []*tenantRuntime
	rdb          *redis.Client
	cookieSecret []byte
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func hostMatches(pattern, host string) bool {
	host = strings.ToLower(strings.Split(host, ":")[0])
	pattern = strings.ToLower(pattern)
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return false
}

func (g *Gateway) resolveTenant(host string) *tenantRuntime {
	for _, t := range g.tenants {
		for _, h := range t.cfg.Hosts {
			if hostMatches(h, host) {
				return t
			}
		}
	}
	return nil
}

func (g *Gateway) tenantByName(name string) *tenantRuntime {
	for _, t := range g.tenants {
		if t.cfg.Name == name {
			return t
		}
	}
	return nil
}

func signSessionID(sessID string, secret []byte) string {
	if len(secret) == 0 {
		return sessID
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(sessID))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return sessID + "." + sig
}

func verifySessionID(cookieVal string, secret []byte) (string, bool) {
	if len(secret) == 0 {
		return cookieVal, cookieVal != ""
	}
	parts := strings.SplitN(cookieVal, ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	expected := signSessionID(parts[0], secret)
	if !hmac.Equal([]byte(cookieVal), []byte(expected)) {
		return "", false
	}
	return parts[0], true
}

func isAPIRequest(r *http.Request) bool {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Authorization")), "bearer ") {
		return true
	}
	uri := r.Header.Get("X-Forwarded-Uri")
	if strings.HasPrefix(uri, "/api/") || uri == "/api" {
		return true
	}
	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		return true
	}
	return false
}

func extractClaims(tok *oidc.IDToken, fallbackOrg string) (userID, orgID, email, roles string) {
	userID = tok.Subject
	var raw map[string]any
	if err := tok.Claims(&raw); err != nil {
		return userID, fallbackOrg, "", ""
	}
	if v, ok := raw["email"].(string); ok {
		email = v
	}
	if v, ok := raw["urn:zitadel:iam:org:id"].(string); ok && v != "" {
		orgID = v
	} else {
		orgID = fallbackOrg
	}
	if roleMap, ok := raw["urn:zitadel:iam:org:project:roles"].(map[string]any); ok {
		keys := make([]string, 0, len(roleMap))
		for k := range roleMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		roles = strings.Join(keys, ",")
	}
	return userID, orgID, email, roles
}

func writeIdentityHeaders(w http.ResponseWriter, userID, orgID, email, roles, accessToken string) {
	w.Header().Set("X-User-Id", userID)
	w.Header().Set("X-Tenant-Id", orgID)
	w.Header().Set("X-User-Email", email)
	w.Header().Set("X-Roles", roles)
	if accessToken != "" {
		w.Header().Set("Authorization", "Bearer "+accessToken)
		w.Header().Set("X-Auth-Request-Access-Token", accessToken)
	}
}

func writeJSON401(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (g *Gateway) handleVerify(w http.ResponseWriter, r *http.Request) {
	// Allow CORS preflight without authentication.
	if strings.EqualFold(r.Header.Get("X-Forwarded-Method"), http.MethodOptions) {
		w.WriteHeader(http.StatusOK)
		return
	}

	fwdHost := r.Header.Get("X-Forwarded-Host")
	if fwdHost == "" {
		fwdHost = r.Host
	}
	tenant := g.resolveTenant(fwdHost)
	if tenant == nil {
		http.Error(w, "unknown tenant host", http.StatusForbidden)
		return
	}

	ctx := r.Context()
	provider, oauthCfg, err := tenant.ensureOIDC(ctx)
	if err != nil {
		log.Printf("[%s] OIDC discovery error: %v", tenant.cfg.Name, err)
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}

	// 1. Bearer mode: explicit Authorization: Bearer header always uses JWT validation.
	authz := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		rawToken := strings.TrimSpace(authz[7:])
		verifierCfg := &oidc.Config{
			SkipClientIDCheck: tenant.cfg.ProjectID == "",
			ClientID:          tenant.cfg.ProjectID,
		}
		tok, err := provider.Verifier(verifierCfg).Verify(ctx, rawToken)
		if err != nil {
			log.Printf("[%s] bearer verify failed host=%s uri=%s: %v", tenant.cfg.Name, fwdHost, r.Header.Get("X-Forwarded-Uri"), err)
			writeJSON401(w, "invalid or expired token")
			return
		}
		userID, orgID, email, roles := extractClaims(tok, tenant.cfg.Name)
		writeIdentityHeaders(w, userID, orgID, email, roles, rawToken)
		w.WriteHeader(http.StatusOK)
		return
	}

	// 2. Cookie / Browser mode -> lookup Redis session, auto-refresh, or 401/302.
	failUnauthenticated := func(reason string) {
		if isAPIRequest(r) {
			log.Printf("[%s] api 401 host=%s uri=%s reason=%s", tenant.cfg.Name, fwdHost, r.Header.Get("X-Forwarded-Uri"), reason)
			writeJSON401(w, reason)
			return
		}
		proto := r.Header.Get("X-Forwarded-Proto")
		if proto == "" {
			proto = "https"
		}
		origURI := r.Header.Get("X-Forwarded-Uri")
		if origURI == "" {
			origURI = "/"
		}
		origURL := fmt.Sprintf("%s://%s%s", proto, fwdHost, origURI)
		cbURL, _ := url.Parse(tenant.cfg.CallbackURL)
		loginURL := fmt.Sprintf("%s://%s/auth/login?rd=%s", cbURL.Scheme, cbURL.Host, url.QueryEscape(origURL))
		log.Printf("[%s] redirect 302 host=%s uri=%s reason=%s", tenant.cfg.Name, fwdHost, origURI, reason)
		http.Redirect(w, r, loginURL, http.StatusFound)
	}

	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		failUnauthenticated("missing session cookie")
		return
	}
	sessID, ok := verifySessionID(cookie.Value, g.cookieSecret)
	if !ok {
		failUnauthenticated("invalid session cookie signature")
		return
	}

	// Basic CSRF Origin check for cookie-authenticated state-changing requests.
	fwdMethod := strings.ToUpper(r.Header.Get("X-Forwarded-Method"))
	if fwdMethod == http.MethodPost || fwdMethod == http.MethodPut || fwdMethod == http.MethodPatch || fwdMethod == http.MethodDelete {
		if origin := r.Header.Get("Origin"); origin != "" {
			if u, err := url.Parse(origin); err != nil || g.resolveTenant(u.Host) != tenant {
				http.Error(w, "csrf origin mismatch", http.StatusForbidden)
				return
			}
		}
	}

	sessKey := fmt.Sprintf("sess:%s:%s", tenant.cfg.Name, sessID)
	rawSess, err := g.rdb.Get(ctx, sessKey).Bytes()
	if err != nil {
		failUnauthenticated("session not found in store")
		return
	}
	var sess Session
	if err := json.Unmarshal(rawSess, &sess); err != nil {
		failUnauthenticated("corrupt session")
		return
	}

	// Silent refresh if access token is near expiry.
	if time.Until(sess.ExpiresAt) < 30*time.Second {
		if sess.RefreshToken == "" {
			_ = g.rdb.Del(ctx, sessKey).Err()
			failUnauthenticated("session expired without refresh token")
			return
		}
		ts := oauthCfg.TokenSource(ctx, &oauth2.Token{RefreshToken: sess.RefreshToken})
		newTok, err := ts.Token()
		if err != nil {
			log.Printf("[%s] token refresh failed for user %s: %v", tenant.cfg.Name, sess.UserID, err)
			_ = g.rdb.Del(ctx, sessKey).Err()
			failUnauthenticated("token refresh failed")
			return
		}
		sess.AccessToken = newTok.AccessToken
		if newTok.RefreshToken != "" {
			sess.RefreshToken = newTok.RefreshToken
		}
		sess.ExpiresAt = newTok.Expiry
		if idTok, ok := newTok.Extra("id_token").(string); ok && idTok != "" {
			sess.IDToken = idTok
		}
		if updated, err := json.Marshal(sess); err == nil {
			_ = g.rdb.Set(ctx, sessKey, updated, sessionTTL).Err()
		}
	}

	writeIdentityHeaders(w, sess.UserID, sess.OrgID, sess.Email, sess.Roles, sess.AccessToken)
	w.WriteHeader(http.StatusOK)
}

func (g *Gateway) handleLogin(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	tenant := g.resolveTenant(host)
	if tenant == nil {
		http.Error(w, "unknown tenant host", http.StatusForbidden)
		return
	}

	rd := r.URL.Query().Get("rd")
	if rd == "" {
		rd = "https://" + host + "/"
	} else {
		u, err := url.Parse(rd)
		if err != nil || g.resolveTenant(u.Host) != tenant {
			http.Error(w, "invalid redirect url", http.StatusBadRequest)
			return
		}
	}

	_, oauthCfg, err := tenant.ensureOIDC(r.Context())
	if err != nil {
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}

	state, err := randomToken(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier, err := randomToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	stBytes, _ := json.Marshal(AuthState{
		Tenant:       tenant.cfg.Name,
		RedirectURL:  rd,
		CodeVerifier: verifier,
	})
	if err := g.rdb.Set(r.Context(), "state:"+state, stBytes, stateTTL).Err(); err != nil {
		http.Error(w, "session store error", http.StatusInternalServerError)
		return
	}

	authURL := oauthCfg.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("code_challenge", pkceChallenge(verifier)),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (g *Gateway) handleCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if state == "" || code == "" {
		http.Error(w, "missing code or state", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	rawState, err := g.rdb.GetDel(ctx, "state:"+state).Bytes()
	if err != nil {
		http.Error(w, "invalid or expired state", http.StatusBadRequest)
		return
	}
	var st AuthState
	if err := json.Unmarshal(rawState, &st); err != nil {
		http.Error(w, "corrupt state", http.StatusBadRequest)
		return
	}

	tenant := g.tenantByName(st.Tenant)
	if tenant == nil {
		http.Error(w, "unknown tenant", http.StatusBadRequest)
		return
	}

	provider, oauthCfg, err := tenant.ensureOIDC(ctx)
	if err != nil {
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}

	tok, err := oauthCfg.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", st.CodeVerifier))
	if err != nil {
		log.Printf("[%s] token exchange failed: %v", tenant.cfg.Name, err)
		http.Error(w, "token exchange failed", http.StatusUnauthorized)
		return
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		http.Error(w, "missing id_token", http.StatusUnauthorized)
		return
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: tenant.cfg.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		log.Printf("[%s] id_token verify failed: %v", tenant.cfg.Name, err)
		http.Error(w, "invalid id_token", http.StatusUnauthorized)
		return
	}

	userID, orgID, email, roles := extractClaims(idToken, tenant.cfg.Name)
	sessID, err := randomToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	sess := Session{
		Tenant:       tenant.cfg.Name,
		UserID:       userID,
		OrgID:        orgID,
		Email:        email,
		Roles:        roles,
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		IDToken:      rawIDToken,
		ExpiresAt:    tok.Expiry,
	}
	sessBytes, _ := json.Marshal(sess)
	if err := g.rdb.Set(ctx, fmt.Sprintf("sess:%s:%s", tenant.cfg.Name, sessID), sessBytes, sessionTTL).Err(); err != nil {
		http.Error(w, "session store error", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    signSessionID(sessID, g.cookieSecret),
		Domain:   tenant.cfg.CookieDomain,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	http.Redirect(w, r, st.RedirectURL, http.StatusFound)
}

func (g *Gateway) handleLogout(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	tenant := g.resolveTenant(host)
	if tenant == nil {
		http.Error(w, "unknown tenant", http.StatusForbidden)
		return
	}

	var idTokenHint string
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		if sessID, ok := verifySessionID(cookie.Value, g.cookieSecret); ok {
			sessKey := fmt.Sprintf("sess:%s:%s", tenant.cfg.Name, sessID)
			if raw, err := g.rdb.GetDel(r.Context(), sessKey).Bytes(); err == nil {
				var sess Session
				if json.Unmarshal(raw, &sess) == nil {
					idTokenHint = sess.IDToken
				}
			}
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Domain:   tenant.cfg.CookieDomain,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	endSession := strings.TrimRight(tenant.cfg.Issuer, "/") + "/oidc/v1/end_session"
	if idTokenHint != "" {
		endSession += "?id_token_hint=" + url.QueryEscape(idTokenHint)
	}
	http.Redirect(w, r, endSession, http.StatusFound)
}

func main() {
	listenAddr := envOr("LISTEN_ADDR", ":4180")
	cfgPath := envOr("TENANTS_CONFIG", "/etc/auth-gateway/tenants.yaml")
	redisAddr := envOr("REDIS_ADDR", "127.0.0.1:6379")
	cookieSecret := []byte(os.Getenv("COOKIE_SECRET"))

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("failed to load tenants config %s: %v", cfgPath, err)
	}
	if len(cfg.Tenants) == 0 {
		log.Fatal("no tenants configured in tenants.yaml")
	}

	rdb := redis.NewClient(&redis.Options{Addr: redisAddr})
	if err := rdb.Ping(context.Background()).Err(); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		log.Printf("warning: initial redis ping failed (%s): %v", redisAddr, err)
	}

	gw := &Gateway{rdb: rdb, cookieSecret: cookieSecret}
	for _, tc := range cfg.Tenants {
		gw.tenants = append(gw.tenants, &tenantRuntime{cfg: tc})
		log.Printf("registered tenant %q hosts=%v issuer=%s", tc.Name, tc.Hosts, tc.Issuer)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/verify", gw.handleVerify)
	mux.HandleFunc("/auth/login", gw.handleLogin)
	mux.HandleFunc("/auth/callback", gw.handleCallback)
	mux.HandleFunc("/auth/logout", gw.handleLogout)

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("auth-gateway listening on %s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down auth-gateway...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	_ = rdb.Close()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
