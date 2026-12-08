// Command app is a small web app that signs users in against an Amazon Cognito
// user pool through the cognito-idp interface endpoint. It never talks to the
// user pool domain (managed login / OAuth 2.0 endpoints), because those are not
// served over AWS PrivateLink.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	clientID := os.Getenv("COGNITO_CLIENT_ID")
	if clientID == "" {
		log.Error("COGNITO_CLIENT_ID is required")
		os.Exit(1)
	}

	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		log.Error("load AWS config", "err", err)
		os.Exit(1)
	}

	srv := &Server{
		Cognito:      cip.NewFromConfig(cfg),
		ClientID:     clientID,
		SecureCookie: true, // browsers accept Secure cookies on http://localhost too
		Log:          log,
		Cache:        NewUserCache(time.Minute),
	}

	addr := ":" + envOr("PORT", "8080")
	hs := &http.Server{
		Addr:              addr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       65 * time.Second, // longer than the ALB idle timeout (60 s)
	}
	log.Info("listening", "addr", addr)
	if err := hs.ListenAndServe(); err != nil {
		log.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
