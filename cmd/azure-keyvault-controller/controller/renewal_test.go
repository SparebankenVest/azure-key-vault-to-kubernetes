package controller

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s/podcert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/util/cert"
)

func TestCertificateRenewal(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	root, err := cert.NewSelfSignedCACert(cert.Config{CommonName: "issuer", NotBefore: time.Now().Add(-90 * 24 * time.Hour)}, key)
	if err != nil {
		t.Fatal(err)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	priv := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	ca := &corev1.Secret{Data: map[string][]byte{"tls.crt": crt, "tls.key": priv}}
	issuer, err := podcert.LoadIssuer(crt, priv)
	if err != nil {
		t.Fatal(err)
	}
	name := podcert.SecretName(priv, "dev", "request")
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "dev", UID: "one", Labels: map[string]string{podcert.RequestLabel: "request"}}}
	pod.Spec.Volumes = []corev1.Volume{{Name: podcert.Volume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: name}}}}
	for _, tc := range []struct {
		name   string
		days   int
		change func(*corev1.Pod, *corev1.Secret)
		renew  bool
	}{
		{"fresh", 90, nil, false}, {"within renewal window", 10, nil, true}, {"expired", -1, nil, true},
		{"replacement Pod", 1, func(p *corev1.Pod, s *corev1.Secret) { p.UID = "two" }, false},
		{"unmounted", 1, func(p *corev1.Pod, s *corev1.Secret) { p.Spec.Volumes = nil }, false},
		{"terminated", 1, func(p *corev1.Pod, s *corev1.Secret) { p.Status.Phase = corev1.PodFailed }, false},
		{"wrong issuer", 1, func(p *corev1.Pod, s *corev1.Secret) { s.Data["ca.crt"] = nil }, false},
		{"foreign owner", 1, func(p *corev1.Pod, s *corev1.Secret) { s.OwnerReferences[0].Kind = "ReplicaSet" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			p := pod.DeepCopy()
			leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pod:one"}, NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 0, tc.days), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			der, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			old := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "dev", UID: "original", ResourceVersion: "2", OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "Pod", Name: p.Name, UID: p.UID}}}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"ca.crt": crt, "tls.crt": old, "tls.key": priv}}
			if tc.change != nil {
				tc.change(p, s)
			}
			client := fake.NewSimpleClientset(p, s.DeepCopy())
			c := Controller{kubeclientset: client}
			if err := c.renewCertificate(t.Context(), s, ca, issuer, now); err != nil {
				t.Fatal(err)
			}
			got, err := client.CoreV1().Secrets("dev").Get(t.Context(), name, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got.UID != s.UID || !bytes.Equal(s.Data["tls.crt"], old) || bytes.Equal(got.Data["tls.crt"], old) == tc.renew {
				t.Fatal("unexpected renewal or cache mutation")
			}
			if tc.renew {
				pair, err := tls.X509KeyPair(got.Data["tls.crt"], got.Data["tls.key"])
				if err != nil {
					t.Fatal(err)
				}
				if pair.Leaf.Subject.CommonName != "pod:one" || !pair.Leaf.NotAfter.After(now.Add(renewBefore)) || pair.Leaf.CheckSignatureFrom(root) != nil || !bytes.Equal(got.Data[podcert.PreviousCertificate], old) {
					t.Fatal("replacement certificate failed validation")
				}
			}
		})
	}
}
