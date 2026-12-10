package credentialprovider

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Azure/go-autorest/autorest/azure"
)

func TestIsAcrRegistry(t *testing.T) {
	provider := CloudConfigCredentialProvider{environment: &azure.Environment{ContainerRegistryDNSSuffix: ".registry.example"}}
	for _, tc := range []struct {
		image string
		want  bool
	}{
		{"registry.azurecr.io/app:1", true},
		{"registry.azurecr.us:443/app:1", true},
		{"registry.registry.example/app:1", true},
		{"untrusted.example/team.azurecr.io/app:1", false},
		{"registry.azurecr.io.untrusted.example/app:1", false},
		{"notazurecr.io/app:1", false},
		{"registry.azurecr.io:5000/app:1", false},
		{"untrusted.example/team.registry.example/app:1", false},
		{"registry.registry.example.untrusted.example/app:1", false},
	} {
		t.Run(tc.image, func(t *testing.T) {
			if got := provider.IsAcrRegistry(tc.image); got != tc.want {
				t.Errorf("IsAcrRegistry(%q) = %t, want %t", tc.image, got, tc.want)
			}
		})
	}
}

func TestCloudConfigExchangesServicePrincipalTokenForACRCredential(t *testing.T) {
	const registry = "registry.azurecr.io"
	const clientSecret = "test-client-secret"
	const azureToken = "test-azure-token"
	const refreshToken = "test-acr-refresh-token"
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_secret") != clientSecret {
			t.Error("identity endpoint did not receive the service-principal secret")
		}
		if r.FormValue("resource") != azure.PublicCloud.ResourceManagerEndpoint {
			t.Errorf("wrong token audience: %q", r.FormValue("resource"))
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":%q,"expires_on":%d}`, azureToken, time.Now().Add(time.Hour).Unix())
	}))
	defer identity.Close()

	oldClient := client
	t.Cleanup(func() { client = oldClient })
	acrClient := *oldClient
	client = &acrClient
	challengeRealm := "https://" + registry + "/oauth2/token"
	exchanges := 0
	client.Transport = acrTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != registry {
			t.Fatalf("unexpected ACR destination: %s", req.URL)
		}
		switch req.Method + " " + req.URL.Path {
		case "GET /v2/":
			header := http.Header{}
			header.Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q,service=%q`, challengeRealm, registry))
			return &http.Response{StatusCode: http.StatusUnauthorized, Header: header, Body: http.NoBody}, nil
		case "POST /oauth2/exchange":
			exchanges++
			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if req.Form.Get("grant_type") != "access_token" || req.Form.Get("access_token") != azureToken || strings.Contains(req.Form.Encode(), clientSecret) {
				t.Fatal("registry should receive only the Azure access token for exchange")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"refresh_token":%q}`, refreshToken)))}, nil
		default:
			return nil, fmt.Errorf("unexpected ACR request: %s %s", req.Method, req.URL.Path)
		}
	})

	env := azure.PublicCloud
	env.ActiveDirectoryEndpoint = identity.URL + "/"
	provider := CloudConfigCredentialProvider{
		config:      &AzureCloudConfig{TenantID: "test-tenant", AADClientID: "test-client", AADClientSecret: clientSecret},
		environment: &env,
	}
	cred, err := provider.GetAcrCredentials(registry)
	if err != nil || cred.Username != dockerTokenLoginUsernameGUID || cred.Password != refreshToken || exchanges != 1 {
		t.Fatalf("expected one successful ACR token exchange, got %d: %v", exchanges, err)
	}

	challengeRealm = "https://other.example/oauth2/token"
	if cred, err := provider.GetAcrCredentials(registry); err == nil || cred.Password != "" || exchanges != 1 {
		t.Fatal("an off-origin challenge should fail before sending the Azure token")
	}
}

type acrTestTransport func(*http.Request) (*http.Response, error)

func (f acrTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
