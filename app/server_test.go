package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

// fakeCognito knows one user, "ana@example.com", password "correct horse".
type fakeCognito struct {
	newPasswordRequired bool
	validAccess         map[string]bool
	getUserCalls        int
	signedOut           bool
}

func newFake() *fakeCognito { return &fakeCognito{validAccess: map[string]bool{}} }

func (f *fakeCognito) InitiateAuth(_ context.Context, in *cip.InitiateAuthInput, _ ...func(*cip.Options)) (*cip.InitiateAuthOutput, error) {
	switch in.AuthFlow {
	case types.AuthFlowTypeUserPasswordAuth:
		if in.AuthParameters["USERNAME"] != "ana@example.com" || in.AuthParameters["PASSWORD"] != "correct horse" {
			return nil, &types.NotAuthorizedException{Message: aws.String("Incorrect username or password.")}
		}
		if f.newPasswordRequired {
			return &cip.InitiateAuthOutput{ChallengeName: types.ChallengeNameTypeNewPasswordRequired, Session: aws.String("sess")}, nil
		}
		return &cip.InitiateAuthOutput{AuthenticationResult: f.issue("at-1")}, nil
	case types.AuthFlowTypeRefreshTokenAuth:
		if in.AuthParameters["REFRESH_TOKEN"] != "rt" {
			return nil, &types.NotAuthorizedException{Message: aws.String("Invalid Refresh Token")}
		}
		return &cip.InitiateAuthOutput{AuthenticationResult: &types.AuthenticationResultType{AccessToken: aws.String("at-2"), ExpiresIn: 900}}, f.allow("at-2")
	}
	return nil, &types.InvalidParameterException{}
}

func (f *fakeCognito) RespondToAuthChallenge(_ context.Context, in *cip.RespondToAuthChallengeInput, _ ...func(*cip.Options)) (*cip.RespondToAuthChallengeOutput, error) {
	if aws.ToString(in.Session) != "sess" {
		return nil, &types.NotAuthorizedException{}
	}
	if len(in.ChallengeResponses["NEW_PASSWORD"]) < 12 {
		return nil, &types.InvalidPasswordException{Message: aws.String("Password not long enough")}
	}
	return &cip.RespondToAuthChallengeOutput{AuthenticationResult: f.issue("at-1")}, nil
}

func (f *fakeCognito) GetUser(_ context.Context, in *cip.GetUserInput, _ ...func(*cip.Options)) (*cip.GetUserOutput, error) {
	f.getUserCalls++
	if !f.validAccess[aws.ToString(in.AccessToken)] {
		return nil, &types.NotAuthorizedException{Message: aws.String("Access Token has expired")}
	}
	return &cip.GetUserOutput{
		Username:       aws.String("4f2c-uuid"),
		UserAttributes: []types.AttributeType{{Name: aws.String("email"), Value: aws.String("ana@example.com")}},
	}, nil
}

func (f *fakeCognito) GlobalSignOut(_ context.Context, in *cip.GlobalSignOutInput, _ ...func(*cip.Options)) (*cip.GlobalSignOutOutput, error) {
	f.signedOut = true
	delete(f.validAccess, aws.ToString(in.AccessToken))
	return &cip.GlobalSignOutOutput{}, nil
}

func (f *fakeCognito) issue(at string) *types.AuthenticationResultType {
	f.validAccess[at] = true
	return &types.AuthenticationResultType{AccessToken: aws.String(at), RefreshToken: aws.String("rt"), ExpiresIn: 900}
}

func (f *fakeCognito) allow(at string) error { f.validAccess[at] = true; return nil }

func newServer(f *fakeCognito) http.Handler {
	s := &Server{Cognito: f, ClientID: "client", SecureCookie: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Cache: NewUserCache(time.Minute)}
	return s.Routes()
}

func post(h http.Handler, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func get(h http.Handler, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func cookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestLoginSetsHardenedCookies(t *testing.T) {
	h := newServer(newFake())
	w := post(h, "/login", url.Values{"username": {"ana@example.com"}, "password": {"correct horse"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("got %d %q", w.Code, w.Header().Get("Location"))
	}
	for _, n := range []string{cookieAccess, cookieRefresh} {
		c := cookie(w, n)
		if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
			t.Fatalf("cookie %s not hardened: %+v", n, c)
		}
	}
}

func TestLoginWrongPasswordIsGeneric(t *testing.T) {
	h := newServer(newFake())
	w := post(h, "/login", url.Values{"username": {"ana@example.com"}, "password": {"nope"}})
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "Incorrect email or password.") {
		t.Fatalf("got %d: %s", w.Code, w.Body.String())
	}
	if cookie(w, cookieAccess) != nil {
		t.Fatal("no cookie expected")
	}
}

func TestLoginFormHasNoPlaceholderLeak(t *testing.T) {
	w := get(newServer(newFake()), "/login")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "no value") {
		t.Fatalf("got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatal("missing CSP")
	}
}

func TestNewPasswordChallenge(t *testing.T) {
	f := newFake()
	f.newPasswordRequired = true
	h := newServer(f)
	w := post(h, "/login", url.Values{"username": {"ana@example.com"}, "password": {"correct horse"}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="session" value="sess"`) {
		t.Fatalf("expected new-password form, got %d: %s", w.Code, w.Body.String())
	}
	w = post(h, "/login/new-password", url.Values{"username": {"ana@example.com"}, "session": {"sess"}, "password": {"short"}, "confirm": {"short"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Password not long enough") {
		t.Fatalf("got %d: %s", w.Code, w.Body.String())
	}
	pw := "a much longer password"
	w = post(h, "/login/new-password", url.Values{"username": {"ana@example.com"}, "session": {"sess"}, "password": {pw}, "confirm": {pw}})
	if w.Code != http.StatusSeeOther || cookie(w, cookieAccess) == nil {
		t.Fatalf("got %d", w.Code)
	}
}

func TestHomeRequiresSignIn(t *testing.T) {
	w := get(newServer(newFake()), "/")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("got %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestHomeShowsUserAndCaches(t *testing.T) {
	f := newFake()
	h := newServer(f)
	at := &http.Cookie{Name: cookieAccess, Value: aws.ToString(f.issue("at-1").AccessToken)}
	for range 3 {
		w := get(h, "/", at)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ana@example.com") {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
	}
	if f.getUserCalls != 1 {
		t.Fatalf("GetUser called %d times, want 1 (cached)", f.getUserCalls)
	}
}

func TestExpiredAccessTokenIsRefreshed(t *testing.T) {
	f := newFake()
	h := newServer(f)
	w := get(h, "/", &http.Cookie{Name: cookieAccess, Value: "expired"}, &http.Cookie{Name: cookieRefresh, Value: "rt"})
	if w.Code != http.StatusOK {
		t.Fatalf("got %d: %s", w.Code, w.Body.String())
	}
	if c := cookie(w, cookieAccess); c == nil || c.Value != "at-2" {
		t.Fatalf("access cookie not renewed: %+v", c)
	}
}

func TestBadRefreshTokenClearsSession(t *testing.T) {
	h := newServer(newFake())
	w := get(h, "/", &http.Cookie{Name: cookieRefresh, Value: "stolen"})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("got %d", w.Code)
	}
	if c := cookie(w, cookieRefresh); c == nil || c.MaxAge >= 0 {
		t.Fatalf("refresh cookie not cleared: %+v", c)
	}
}

func TestLogoutSignsOutGlobally(t *testing.T) {
	f := newFake()
	h := newServer(f)
	f.issue("at-1")
	w := post(h, "/logout", nil, &http.Cookie{Name: cookieAccess, Value: "at-1"})
	if w.Code != http.StatusSeeOther || !f.signedOut {
		t.Fatalf("got %d signedOut=%v", w.Code, f.signedOut)
	}
	if get(h, "/", &http.Cookie{Name: cookieAccess, Value: "at-1"}).Code != http.StatusSeeOther {
		t.Fatal("token still accepted after sign-out")
	}
}

func TestCrossOriginPostRefused(t *testing.T) {
	h := newServer(newFake())
	r := httptest.NewRequest(http.MethodPost, "http://app.internal.example.com/login", strings.NewReader("username=a&password=b"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("got %d", w.Code)
	}
}

func TestHealthz(t *testing.T) {
	if w := get(newServer(newFake()), "/healthz"); w.Code != http.StatusOK {
		t.Fatalf("got %d", w.Code)
	}
}
