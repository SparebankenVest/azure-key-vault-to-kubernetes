package registry

import (
	"net/http"
	"strings"
	"testing"
)

func TestTrustedRegistries(t *testing.T) {
	t.Setenv("AKV2K8S_TRUSTED_REGISTRIES", "demo.azurecr.io, private.example:5000")
	for host, want := range map[string]bool{"demo.azurecr.io": true, "demo.azurecr.io:443": true, "other.azurecr.io": false, "demo.azurecr.io.example": false, "private.example:5000": true, "demo.azurecr.io:5000": false} {
		if trustedRegistry(host) != want {
			t.Error(host)
		}
	}
}

func TestACRTransportKeepsCredentialTrafficOnRegistry(t *testing.T) {
	for _, tt := range []struct {
		name, method, url string
		body, auth        bool
		allowed           bool
	}{
		{"token exchange", http.MethodPost, "https://registry.azurecr.io/oauth2/token", true, false, true},
		{"anonymous blob redirect", http.MethodGet, "https://storage.example/blob", false, false, true},
		{"cross-host token exchange", http.MethodPost, "https://storage.example/token", true, false, false},
		{"cross-host authorization", http.MethodGet, "https://storage.example/token", false, true, false},
		{"plaintext authorization", http.MethodGet, "http://registry.azurecr.io/v2/", false, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptestRequest(t, tt.method, tt.url, tt.body)
			if tt.auth {
				req.Header.Set("Authorization", "Bearer test")
			}
			forwarded := false
			transport := acrTransport{host: "registry.azurecr.io", inner: registryTestTransport(func(*http.Request) (*http.Response, error) {
				forwarded = true
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
			})}
			_, err := transport.RoundTrip(req)
			if forwarded != tt.allowed || (err == nil) != tt.allowed {
				t.Errorf("forwarded = %t, err = %v, want allowed = %t", forwarded, err, tt.allowed)
			}
		})
	}
}

func httptestRequest(t *testing.T, method, target string, body bool) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if body {
		req, err = http.NewRequest(method, target, strings.NewReader("refresh_token=test"))
	}
	if err != nil {
		t.Fatal(err)
	}
	return req
}

type registryTestTransport func(*http.Request) (*http.Response, error)

func (f registryTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
