// Package podcert shares the Pod certificate format between admission and renewal.
package podcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"
)

const (
	RequestLabel        = "akv2k8s.io/client-certificate"
	Volume              = "akv2k8s-client-cert"
	Prefix              = "akv2k8s-pod-"
	PreviousCertificate = "previous.crt"
)

func SecretName(key []byte, namespace, id string) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "akv2k8s/client-certificate/v1\x00%s\x00%s", namespace, id)
	return Prefix + hex.EncodeToString(mac.Sum(nil)[:20])
}

func RequestedName(pod *corev1.Pod, key []byte) string {
	id := pod.Labels[RequestLabel]
	if id == "" || pod.UID == "" || pod.Name == "" || pod.Namespace == "" || pod.DeletionTimestamp != nil ||
		pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return ""
	}
	name := SecretName(key, pod.Namespace, id)
	for _, v := range pod.Spec.Volumes {
		if v.Name == Volume && v.Secret != nil && v.Secret.SecretName == name {
			return name
		}
	}
	return ""
}

type ClientCertificate struct {
	CA  []byte
	Crt []byte
	Key []byte
}

func LoadIssuer(caCert, caKey []byte) (tls.Certificate, error) {
	ca, err := tls.X509KeyPair(caCert, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	if ca.Leaf == nil {
		ca.Leaf, err = x509.ParseCertificate(ca.Certificate[0])
		if err != nil {
			return tls.Certificate{}, err
		}
	}
	now := time.Now()
	if !ca.Leaf.IsCA || now.Before(ca.Leaf.NotBefore) || !now.Before(ca.Leaf.NotAfter) ||
		(ca.Leaf.KeyUsage != 0 && ca.Leaf.KeyUsage&x509.KeyUsageCertSign == 0) {
		return tls.Certificate{}, fmt.Errorf("client certificate issuer is not a currently valid signing CA")
	}
	return ca, nil
}

func Issue(uid types.UID, caCert []byte, ca tls.Certificate) (*ClientCertificate, error) {
	x509Ca := ca.Leaf
	klog.V(4).InfoS("generating client key")
	// Kubelet may already be waiting on this volume. P-256 avoids RSA prime
	// generation on the Pod startup path and works with existing RSA CAs.
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	klog.V(4).InfoS("generating serial number")
	now := time.Now()
	if x509Ca == nil || !now.Before(x509Ca.NotAfter) {
		return nil, fmt.Errorf("client certificate issuer is not a currently valid CA")
	}
	expires := now.AddDate(0, 24, 0)
	if expires.After(x509Ca.NotAfter) {
		expires = x509Ca.NotAfter
	}
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %s", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"akv2k8s"},
			CommonName:   "pod:" + string(uid),
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              expires,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	klog.V(4).InfoS("creating x509 certificate")
	certByte, err := x509.CreateCertificate(rand.Reader, &template, x509Ca, &clientKey.PublicKey, ca.PrivateKey)
	if err != nil {
		return nil, err
	}

	certBlock := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certByte,
	}
	pemCert := pem.EncodeToMemory(certBlock)

	keyBytes, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		return nil, err
	}

	keyBlock := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyBytes,
	}

	pemKey := pem.EncodeToMemory(keyBlock)

	return &ClientCertificate{
		CA:  caCert,
		Crt: pemCert,
		Key: pemKey,
	}, nil
}
