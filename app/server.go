package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

//go:embed templates/*.html static/*
var assets embed.FS

var pages = template.Must(template.ParseFS(assets, "templates/*.html"))

// Cognito is the subset of the user pools API the app uses. Every call here is a
// user pool API action, which the cognito-idp interface endpoint serves. None
// needs AWS credentials: they are authorized by the app client ID or a token.
type Cognito interface {
	InitiateAuth(context.Context, *cip.InitiateAuthInput, ...func(*cip.Options)) (*cip.InitiateAuthOutput, error)
	RespondToAuthChallenge(context.Context, *cip.RespondToAuthChallengeInput, ...func(*cip.Options)) (*cip.RespondToAuthChallengeOutput, error)
	GetUser(context.Context, *cip.GetUserInput, ...func(*cip.Options)) (*cip.GetUserOutput, error)
	GlobalSignOut(context.Context, *cip.GlobalSignOutInput, ...func(*cip.Options)) (*cip.GlobalSignOutOutput, error)
}

const (
	cookieAccess  = "__Host-at"
	cookieRefresh = "__Host-rt"
)

type Server struct {
	Cognito      Cognito
	ClientID     string
	SecureCookie bool
	Log          *slog.Logger
	Cache        *UserCache
}

// User is what the home page shows.
type User struct {
	Username   string
	Attributes map[string]string
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.Handle("GET /static/", http.FileServerFS(assets))
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /login/new-password", s.newPassword)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /{$}", s.home)
	return securityHeaders(sameOrigin(mux))
}

func (s *Server) loginForm(w http.ResponseWriter, _ *http.Request) {
	s.render(w, http.StatusOK, "login.html", map[string]any{})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	username, password := r.PostFormValue("username"), r.PostFormValue("password")
	if username == "" || password == "" {
		s.render(w, http.StatusBadRequest, "login.html", map[string]any{"Error": "Enter your email and password."})
		return
	}
	out, err := s.Cognito.InitiateAuth(r.Context(), &cip.InitiateAuthInput{
		AuthFlow:       types.AuthFlowTypeUserPasswordAuth,
		ClientId:       aws.String(s.ClientID),
		AuthParameters: map[string]string{"USERNAME": username, "PASSWORD": password},
	})
	if err != nil {
		s.authFailed(w, "login.html", err, map[string]any{"Username": username})
		return
	}
	switch {
	case out.AuthenticationResult != nil:
		s.signedIn(w, r, out.AuthenticationResult, true)
	case out.ChallengeName == types.ChallengeNameTypeNewPasswordRequired:
		s.render(w, http.StatusOK, "new-password.html", map[string]any{
			"Username": username, "Session": aws.ToString(out.Session),
		})
	default:
		s.Log.Warn("unsupported challenge", "challenge", out.ChallengeName)
		s.render(w, http.StatusForbidden, "login.html", map[string]any{"Error": "This sign-in step is not supported."})
	}
}

// newPassword answers NEW_PASSWORD_REQUIRED, which every user created with
// AdminCreateUser gets on first sign-in.
func (s *Server) newPassword(w http.ResponseWriter, r *http.Request) {
	username, session := r.PostFormValue("username"), r.PostFormValue("session")
	pw, confirm := r.PostFormValue("password"), r.PostFormValue("confirm")
	data := map[string]any{"Username": username, "Session": session}
	if pw == "" || pw != confirm {
		data["Error"] = "The passwords do not match."
		s.render(w, http.StatusBadRequest, "new-password.html", data)
		return
	}
	out, err := s.Cognito.RespondToAuthChallenge(r.Context(), &cip.RespondToAuthChallengeInput{
		ChallengeName:      types.ChallengeNameTypeNewPasswordRequired,
		ClientId:           aws.String(s.ClientID),
		Session:            aws.String(session),
		ChallengeResponses: map[string]string{"USERNAME": username, "NEW_PASSWORD": pw},
	})
	if err != nil {
		var invalid *types.InvalidPasswordException
		if errors.As(err, &invalid) {
			data["Error"] = aws.ToString(invalid.Message)
			s.render(w, http.StatusBadRequest, "new-password.html", data)
			return
		}
		s.authFailed(w, "login.html", err, map[string]any{"Username": username})
		return
	}
	if out.AuthenticationResult == nil {
		s.render(w, http.StatusForbidden, "login.html", map[string]any{"Error": "This sign-in step is not supported."})
		return
	}
	s.signedIn(w, r, out.AuthenticationResult, true)
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(w, r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "home.html", map[string]any{"User": user})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieAccess); err == nil {
		// Revokes every refresh token of the user, on every device.
		if _, err := s.Cognito.GlobalSignOut(r.Context(), &cip.GlobalSignOutInput{AccessToken: aws.String(c.Value)}); err != nil {
			s.Log.Info("global sign-out failed", "err", err)
		}
		s.Cache.Delete(c.Value)
	}
	s.clearCookies(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// currentUser validates the access token by calling GetUser through the
// endpoint, so a revoked or expired token is refused by Cognito itself. When it
// has expired, it is refreshed once with the refresh token.
func (s *Server) currentUser(w http.ResponseWriter, r *http.Request) (*User, bool) {
	if c, err := r.Cookie(cookieAccess); err == nil {
		if u, err := s.getUser(r.Context(), c.Value); err == nil {
			return u, true
		}
	}
	rt, err := r.Cookie(cookieRefresh)
	if err != nil {
		return nil, false
	}
	out, err := s.Cognito.InitiateAuth(r.Context(), &cip.InitiateAuthInput{
		AuthFlow:       types.AuthFlowTypeRefreshTokenAuth,
		ClientId:       aws.String(s.ClientID),
		AuthParameters: map[string]string{"REFRESH_TOKEN": rt.Value},
	})
	if err != nil || out.AuthenticationResult == nil {
		s.clearCookies(w)
		return nil, false
	}
	// Refresh token rotation may return a new refresh token.
	s.setCookies(w, out.AuthenticationResult, out.AuthenticationResult.RefreshToken != nil)
	u, err := s.getUser(r.Context(), aws.ToString(out.AuthenticationResult.AccessToken))
	if err != nil {
		return nil, false
	}
	return u, true
}

func (s *Server) getUser(ctx context.Context, accessToken string) (*User, error) {
	if u, ok := s.Cache.Get(accessToken); ok {
		return u, nil
	}
	out, err := s.Cognito.GetUser(ctx, &cip.GetUserInput{AccessToken: aws.String(accessToken)})
	if err != nil {
		return nil, err
	}
	u := &User{Username: aws.ToString(out.Username), Attributes: map[string]string{}}
	for _, a := range out.UserAttributes {
		u.Attributes[aws.ToString(a.Name)] = aws.ToString(a.Value)
	}
	s.Cache.Put(accessToken, u)
	return u, nil
}

func (s *Server) signedIn(w http.ResponseWriter, r *http.Request, res *types.AuthenticationResultType, withRefresh bool) {
	s.setCookies(w, res, withRefresh)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) setCookies(w http.ResponseWriter, res *types.AuthenticationResultType, withRefresh bool) {
	http.SetCookie(w, s.cookie(cookieAccess, aws.ToString(res.AccessToken), int(res.ExpiresIn)))
	if withRefresh && res.RefreshToken != nil {
		http.SetCookie(w, s.cookie(cookieRefresh, aws.ToString(res.RefreshToken), 12*3600))
	}
}

func (s *Server) clearCookies(w http.ResponseWriter) {
	http.SetCookie(w, s.cookie(cookieAccess, "", -1))
	http.SetCookie(w, s.cookie(cookieRefresh, "", -1))
}

func (s *Server) cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.SecureCookie, SameSite: http.SameSiteStrictMode,
	}
}

// authFailed gives the same answer for an unknown user and a wrong password.
func (s *Server) authFailed(w http.ResponseWriter, page string, err error, data map[string]any) {
	var notAuth *types.NotAuthorizedException
	var notFound *types.UserNotFoundException
	var tooMany *types.TooManyRequestsException
	switch {
	case errors.As(err, &notAuth), errors.As(err, &notFound):
		data["Error"] = "Incorrect email or password."
		s.render(w, http.StatusUnauthorized, page, data)
	case errors.As(err, &tooMany):
		data["Error"] = "Too many attempts. Try again in a minute."
		s.render(w, http.StatusTooManyRequests, page, data)
	default:
		s.Log.Error("cognito call failed", "err", err)
		data["Error"] = "Sign-in is unavailable right now."
		s.render(w, http.StatusBadGateway, page, data)
	}
}

func (s *Server) render(w http.ResponseWriter, status int, page string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, page, data); err != nil {
		s.Log.Error("render", "page", page, "err", err)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin refuses cross-site form posts (login CSRF). SameSite=Strict
// cookies already protect the signed-in actions.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Host != r.Host {
					http.Error(w, "cross-origin request refused", http.StatusForbidden)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// UserCache keeps GetUser answers for a short time, so a page view does not
// always cost a Cognito call. A revoked token stays usable here for at most ttl.
type UserCache struct {
	ttl time.Duration
	mu  sync.Mutex
	m   map[[32]byte]cached
}

type cached struct {
	u   *User
	exp time.Time
}

func NewUserCache(ttl time.Duration) *UserCache {
	return &UserCache{ttl: ttl, m: map[[32]byte]cached{}}
}

func (c *UserCache) Get(token string) (*User, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := sha256.Sum256([]byte(token))
	e, ok := c.m[k]
	if !ok || time.Now().After(e.exp) {
		delete(c.m, k)
		return nil, false
	}
	return e.u, true
}

func (c *UserCache) Put(token string, u *User) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.m) > 10_000 {
		for k, e := range c.m {
			if now.After(e.exp) {
				delete(c.m, k)
			}
		}
	}
	c.m[sha256.Sum256([]byte(token))] = cached{u: u, exp: now.Add(c.ttl)}
}

func (c *UserCache) Delete(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, sha256.Sum256([]byte(token)))
}
