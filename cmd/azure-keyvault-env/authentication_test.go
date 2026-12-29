package main

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"k8s.io/client-go/util/cert"
)

func TestAuthServiceResponses(t *testing.T) {
	previous := config
	t.Cleanup(func() { config = previous })
	config.retryTimes, config.waitTimeBetweenRetries = 3, 0
	var attempts atomic.Int32
	var status int
	var body string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) > 1 && status == http.StatusServiceUnavailable {
			_, _ = w.Write([]byte(`{"oauth_token":"recovered"}`))
			return
		}
		if r.URL.Path == "/redirected" {
			t.Error("followed authentication redirect")
			return
		}
		w.Header().Set("Location", "/redirected")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	crt, key, err := cert.GenerateSelfSignedCertKey("localhost", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	for name, data := range map[string][]byte{"ca.crt": ca, "tls.crt": crt, "tls.key": key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		status   int
		body     string
		valid    bool
		requests int32
	}{
		{http.StatusOK, `{"oauth_token":"test"}`, true, 1},
		{http.StatusOK, `null`, false, 1},
		{http.StatusOK, `{}`, false, 1},
		{http.StatusFound, ``, false, 1},
		{http.StatusForbidden, ``, false, 1},
		{http.StatusServiceUnavailable, ``, true, 2},
		{http.StatusBadGateway, ``, false, 3},
	} {
		attempts.Store(0)
		status, body = tc.status, tc.body
		_, err := getCredentialsAuthService(server.URL, dir)
		if (err == nil) != tc.valid || attempts.Load() != tc.requests {
			t.Errorf("status %d body %q attempts %d: %v", status, body, attempts.Load(), err)
		}
	}
}
