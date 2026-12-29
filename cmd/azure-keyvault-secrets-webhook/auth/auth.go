package auth

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s/podcert"
	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/azure"
	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/spf13/viper"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"
)

// AzureCloudEnv defines the different Azure cloud environments
type AzureCloudEnv string

const (
	AzurePublicCloud       AzureCloudEnv = "AzurePublicCloud"
	AzureUSGovernmentCloud AzureCloudEnv = "AzureUSGovernment"
	// Add other environments if needed, e.g., AzureChinaCloud, AzureGermanyCloud
)

// keyVaultScopes maps AzureCloudEnv to its corresponding Key Vault default scope
var keyVaultScopes = map[AzureCloudEnv]string{
	AzurePublicCloud:       "https://vault.azure.net/.default",
	AzureUSGovernmentCloud: "https://vault.usgovcloudapi.net/.default",
	// Add other environments as they are needed
}

type AuthService struct {
	kubeclient    kubernetes.Interface
	credentials   azure.LegacyTokenCredential
	caCert        []byte
	caKey         []byte
	issuer        tls.Certificate
	keyVaultScope string // Added field for configurable Key Vault scope
}

func fileExists(filename string) bool {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) {
		return false
	}
	return !info.IsDir()
}

// NewAuthService creates a new authentication service for akv2k8s
func NewAuthService(kubeclient kubernetes.Interface, credentials azure.LegacyTokenCredential) (*AuthService, error) {
	caCertDir := viper.GetString("ca_cert_dir")
	if caCertDir == "" {
		klog.InfoS("missing env var - must exist to use auth service", "env", "CA_CERT_DIR")
		return nil, fmt.Errorf("no ca cert directory found")
	}

	caCertFile := filepath.Join(caCertDir, "tls.crt")
	caKeyFile := filepath.Join(caCertDir, "tls.key")
	klog.V(4).InfoS("auth service ca cert", "file", caCertFile)
	klog.V(4).InfoS("auth service ca key", "file", caKeyFile)

	if !fileExists(caCertFile) {
		klog.InfoS("file does not exist", "file", caCertFile)
		return nil, fmt.Errorf("file does not exist")
	}

	if !fileExists(caKeyFile) {
		klog.InfoS("file does not exist", "file", caKeyFile)
		return nil, fmt.Errorf("file does not exist")
	}

	var err error
	caCert, err := os.ReadFile(caCertFile)
	if err != nil {
		klog.ErrorS(err, "failed to read pem file for ca cert", "file", caCertFile)
		return nil, err
	}

	if len(caCert) == 0 {
		klog.InfoS("file is empty ", "file", caCertFile)
		return nil, fmt.Errorf("file %s is empty", caCertFile)
	}

	caKey, err := os.ReadFile(caKeyFile)
	if err != nil {
		klog.ErrorS(err, "failed to read pem file for ca key", "file", caKeyFile)
		return nil, err
	}

	if len(caKey) == 0 {
		klog.InfoS("file is empty ", "file", caKeyFile)
		return nil, fmt.Errorf("file %s is empty", caKeyFile)
	}

	issuer, err := podcert.LoadIssuer(caCert, caKey)
	if err != nil {
		return nil, fmt.Errorf("load client certificate issuer: %w", err)
	}
	issuerExpiry.Set(float64(issuer.Leaf.NotAfter.Unix()))

	// Determine the Azure environment from environment variable
	azureEnvStr := os.Getenv("AZURE_ENVIRONMENT")
	if azureEnvStr == "" {
		azureEnvStr = string(AzurePublicCloud) // Default to Azure Public Cloud if not set
	}

	azureEnv := AzureCloudEnv(azureEnvStr)
	keyVaultScope, found := keyVaultScopes[azureEnv]
	if !found {
		klog.InfoS("unsupported AZURE_ENVIRONMENT specified, defaulting to Azure Public Cloud Key Vault scope", "environment", azureEnvStr)
		keyVaultScope = keyVaultScopes[AzurePublicCloud]
	}
	klog.InfoS("using Azure Key Vault scope", "environment", azureEnvStr, "scope", keyVaultScope)

	return &AuthService{
		kubeclient:    kubeclient,
		credentials:   credentials,
		caCert:        caCert,
		caKey:         caKey,
		issuer:        issuer,
		keyVaultScope: keyVaultScope, // Initialize the new field
	}, nil
}

var (
	issuerExpiry = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "akv2k8s_client_ca_expiry_timestamp_seconds",
		Help: "Unix timestamp at which the loaded client certificate signing CA expires.",
	})

	authRequestsCounter = promauto.NewCounter(prometheus.CounterOpts{
		Name: "akv2k8s_auth_requests_total",
		Help: "The total number of successful auth requests",
	})

	authRequestsFailures = promauto.NewCounter(prometheus.CounterOpts{
		Name: "akv2k8s_auth_requests_failed_total",
		Help: "The total number failed auth requests",
	})
)

// AuthHandler handles authentiction requests to the Auth Service
func (a AuthService) AuthHandler(w http.ResponseWriter, r *http.Request) {
	authRequestsCounter.Inc()

	if r.Method == "GET" {
		vars := mux.Vars(r)
		pod := podData{
			name:      vars["pod"],
			namespace: vars["namespace"],
		}

		if pod.name == "" || pod.namespace == "" {
			klog.InfoS("failed to parse url parameters", "pod", pod.name, "namespace", pod.namespace)
			http.Error(w, "", http.StatusBadRequest)
			authRequestsFailures.Inc()
			return
		}

		err := a.authorizeClient(r, pod)

		if err != nil {
			klog.ErrorS(err, "failed to authorize request", "pod", pod.name, "namespace", pod.namespace)
			http.Error(w, "", http.StatusForbidden)
			authRequestsFailures.Inc()
			return
		}

		token, err := a.credentials.GetToken(r.Context(), policy.TokenRequestOptions{Scopes: []string{a.keyVaultScope}})
		if err != nil {
			klog.ErrorS(err, "failed to get token", "pod", pod.name, "namespace", pod.namespace)
			// Ensure an error response is sent to the client
			http.Error(w, "Failed to get Azure token", http.StatusInternalServerError)
			return // Added return to prevent further execution after error
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		if err := json.NewEncoder(w).Encode(map[string]string{"oauth_token": token.Token}); err != nil {
			klog.ErrorS(err, "failed to json encode token", "pod", pod.name, "namespace", pod.namespace)
			http.Error(w, err.Error(), http.StatusInternalServerError)
		} else {
			klog.InfoS("served oauth token", "pod", pod.name, "namespace", pod.namespace)
		}
	} else {
		authRequestsFailures.Inc()
		klog.InfoS("invalid request method")
		http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
	}
}

// AuthValidateHandler lets legacy clients proceed to mTLS. Plain HTTP must
// never read or change credentials, even for clients with a stale certificate.
func (a AuthService) AuthValidateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a AuthService) newPodSecret(pod *corev1.Pod, name string) (*corev1.Secret, error) {
	clientCert, err := podcert.Issue(pod.UID, a.caCert, a.issuer)
	if err != nil {
		return nil, err
	}

	value := map[string][]byte{
		"ca.crt":  clientCert.CA,
		"tls.crt": clientCert.Crt,
		"tls.key": clientCert.Key,
	}

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: pod.Namespace,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID,
			}},
		},
		Type: corev1.SecretTypeTLS,
		Data: value,
	}

	return secret, nil
}

// NewMTLSServer creates a new http server with mtls authentication enabled
func (a AuthService) NewMTLSServer(router http.Handler, url string) *http.Server {
	clientCertPool := x509.NewCertPool()
	clientCertPool.AppendCertsFromPEM(a.caCert)

	tlsConfig := &tls.Config{
		ClientAuth:               tls.RequireAndVerifyClientCert,
		ClientCAs:                clientCertPool,
		PreferServerCipherSuites: true,
		MinVersion:               tls.VersionTLS12,
	}

	return &http.Server{
		Addr:         url,
		TLSConfig:    tlsConfig,
		Handler:      router,
		WriteTimeout: 15 * time.Second,
		ReadTimeout:  15 * time.Second,
	}
}
