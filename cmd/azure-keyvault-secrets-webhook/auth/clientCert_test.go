package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s/podcert"
	"k8s.io/client-go/util/cert"
)

func testIssuer(t testing.TB) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := cert.NewSelfSignedCACert(cert.Config{CommonName: "test CA"}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func TestPodCertificateMTLS(t *testing.T) {
	ca, key := testIssuer(t)
	issuer, err := podcert.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := podcert.Issue("one", ca, issuer)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(issued.Crt, issued.Key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(issued.CA)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chain := r.TLS.VerifiedChains[0]
		if chain[0].Subject.CommonName != "pod:one" || chain[0].NotAfter.After(chain[1].NotAfter) {
			t.Error("wrong Pod identity or validity period")
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{pair}
	for range 2 { // A restarted container reuses its mounted key pair.
		res, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		client.CloseIdleConnections()
	}
}

func TestRejectNonCAIssuer(t *testing.T) {
	leaf, key, err := cert.GenerateSelfSignedCertKey("localhost", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := podcert.LoadIssuer(leaf, key); err == nil {
		t.Fatal("accepted a serving certificate as a signing CA")
	}
}

func BenchmarkPodCertificate(b *testing.B) {
	ca, key := testIssuer(b)
	issuer, err := podcert.LoadIssuer(ca, key)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := podcert.Issue("one", ca, issuer); err != nil {
			b.Fatal(err)
		}
	}
}
