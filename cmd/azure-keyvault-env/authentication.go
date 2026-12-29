// Copyright © 2020 Sparebanken Vest
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Note: Code is based on bank-vaults from Banzai Cloud
//       (https://github.com/banzaicloud/bank-vaults)

package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"syscall"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/azure"
	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/azure/credentialprovider"
	"k8s.io/klog/v2"
)

func createHTTPClientWithTrustedCAAndMtls(caCert, clientCert, clientKey []byte) (*http.Client, error) {
	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("invalid auth service CA certificate")
	}

	clientKeyPair, err := tls.X509KeyPair(clientCert, clientKey)
	if err != nil {
		return nil, err
	}

	tlsConf := &tls.Config{
		RootCAs:      caCertPool,
		Certificates: []tls.Certificate{clientKeyPair},
	}

	tlsClient := &http.Client{
		Timeout: time.Second * 10,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: tlsConf,
		},
	}
	return tlsClient, nil
}

func createMtlsClient(clientCertDir string) (*http.Client, error) {
	// caCert, clientCert, clientKey []byte
	caCert, err := os.ReadFile(path.Join(clientCertDir, "ca.crt"))
	if err != nil {
		return nil, err
	}

	clientCert, err := os.ReadFile(path.Join(clientCertDir, "tls.crt"))
	if err != nil {
		return nil, err
	}

	clientKey, err := os.ReadFile(path.Join(clientCertDir, "tls.key"))
	if err != nil {
		return nil, err
	}

	return createHTTPClientWithTrustedCAAndMtls(caCert, clientCert, clientKey)
}

func getCredentials() (azure.LegacyTokenCredential, string, error) {
	provider, err := credentialprovider.NewFromEnvironment()
	if err != nil {
		return nil, "", fmt.Errorf("failed to create credentials provider for azure key vault, error: %w", err)
	}

	creds, err := provider.GetAzureKeyVaultCredentials()
	if err != nil {
		return nil, "", fmt.Errorf("failed to get credentials for azure key vault, error: %w", err)
	}
	return creds, provider.GetAzureKeyVaultDNSSuffix(), nil
}

func getCredentialsAuthService(authServiceAddress, clientCertDir string) (azure.LegacyTokenCredential, error) {
	endpoint, err := url.Parse(authServiceAddress)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, fmt.Errorf("expected an HTTPS auth service address")
	}
	client, err := createMtlsClient(clientCertDir)
	if err != nil {
		return nil, fmt.Errorf("failed to create mtls http client, err: %w", err)
	}

	endpoint = endpoint.JoinPath("auth", config.namespace, config.podName)
	klog.InfoS("requesting azure key vault oauth token")

	defer client.CloseIdleConnections()
	var res *http.Response
	// Rolling upgrades may briefly leave the Service without a ready backend.
	// Never retry a rejected identity, TLS verification failure or redirect.
	err = retry(config.retryTimes, time.Duration(config.waitTimeBetweenRetries)*time.Second, func() error {
		var requestErr error
		res, requestErr = client.Get(endpoint.String())
		if requestErr != nil {
			var networkErr net.Error
			if errors.Is(requestErr, syscall.ECONNREFUSED) || errors.Is(requestErr, syscall.ECONNRESET) ||
				errors.Is(requestErr, io.EOF) || (errors.As(requestErr, &networkErr) && networkErr.Timeout()) {
				return requestErr
			}
			return stop{requestErr}
		}
		if res.StatusCode == http.StatusOK {
			return nil
		}
		res.Body.Close()
		statusErr := fmt.Errorf("auth service returned status %d", res.StatusCode)
		switch res.StatusCode {
		case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return statusErr
		default:
			return stop{statusErr}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("request token failed, err: %w", err)
	}
	defer res.Body.Close()

	var creds credentialprovider.OAuthCredentials
	err = json.NewDecoder(res.Body).Decode(&creds)
	if err != nil {
		return nil, fmt.Errorf("failed to decode body, error %w", err)
	}

	if creds.OAuthToken == "" {
		return nil, fmt.Errorf("auth service returned an empty token")
	}
	klog.InfoS("successfully received oauth token")
	return azure.NewLegacyTokenCredentialOauth(creds.OAuthToken), nil
}

func verifyPKCS(signature string, plaintext string, pubkey rsa.PublicKey) bool {
	sig, _ := base64.StdEncoding.DecodeString(signature)
	hashed := sha256.Sum256([]byte(plaintext))
	err := rsa.VerifyPKCS1v15(&pubkey, crypto.SHA256, hashed[:], sig)
	return err == nil
}

func parseRsaPublicKey(pubPem string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pubPem))
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block containing public signing key")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	switch pub := pub.(type) {
	case *rsa.PublicKey:
		return pub, nil
	default:
		break // fall through
	}
	return nil, fmt.Errorf("key type is not RSA")
}

func validateArgsSignature(origArgs, signatureB64, pubKeyBase64 string) {
	signatureArray, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		klog.ErrorS(err, "failed to decode base64 signature string")
		os.Exit(1)
	}

	signature := string(signatureArray)

	bPubKey, err := base64.StdEncoding.DecodeString(pubKeyBase64)
	if err != nil {
		klog.ErrorS(err, "failed to decode base64 public key string")
		os.Exit(1)
	}

	pubKey := string(bPubKey)

	pubRsaKey, err := parseRsaPublicKey(pubKey)
	if err != nil {
		klog.ErrorS(err, "failed to parse rsa public key to verify args")
		os.Exit(1)
	}

	if !verifyPKCS(signature, origArgs, *pubRsaKey) {
		klog.ErrorS(fmt.Errorf("pkcs signature verification failed"), "args does not match original args defined by env-injector")
		os.Exit(1)
	}
}
