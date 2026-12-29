package controller

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s/podcert"
	fakevault "github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/azure/keyvault/client/fake"
	clientset "github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/k8s/client/clientset/versioned"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/cert"
)

// Use a dedicated Kind kubeconfig with the AKVS CRD installed. The only fake
// is the Azure value source; resource versions, owners and status use Kubernetes.
func kindClients(t *testing.T) (*kubernetes.Clientset, *clientset.Clientset, string) {
	t.Helper()
	path := os.Getenv("AKV2K8S_KIND_KUBECONFIG")
	if path == "" {
		t.Skip("set AKV2K8S_KIND_KUBECONFIG for disposable Kind test")
	}
	cfg, err := clientcmd.LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cfg.CurrentContext, "kind-") {
		t.Fatal("expected Kind context")
	}
	rc, err := clientcmd.NewDefaultClientConfig(*cfg, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	kube := kubernetes.NewForConfigOrDie(rc)
	ctx := t.Context()
	ns, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "rotation-"}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kube.CoreV1().Namespaces().Delete(context.Background(), ns.Name, metav1.DeleteOptions{}); err != nil {
			t.Error(err)
		}
	})
	return kube, clientset.NewForConfigOrDie(rc), ns.Name
}

func TestKindSharedRotation(t *testing.T) {
	kube, akvs, ns := kindClients(t)
	ctx := t.Context()
	writers := akvs.AzureKeyVaultV2beta1().AzureKeyVaultSecrets(ns)
	secrets := kube.CoreV1().Secrets(ns)
	first, second := outputWriter("first", "shared", "clientId"), outputWriter("second", "shared", "clientToken")
	first.Namespace, second.Namespace = ns, ns
	first.UID, second.UID = "", ""
	first.Spec.Vault.Name, second.Spec.Vault.Name = "test-kv", "test-kv"
	first.Spec.Vault.Object.Name, second.Spec.Vault.Object.Name = "first", "second"
	first.Spec.Vault.Object.ContentType, second.Spec.Vault.Object.ContentType = "application/x-json", "application/x-json"
	first, err := writers.Create(ctx, first, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	second, err = writers.Create(ctx, second, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var original string
	for _, step := range []struct{ name, value string }{{"first", "a"}, {"second", "b"}, {"second", "rotated"}} {
		first, err = writers.Get(ctx, "first", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		second, err = writers.Get(ctx, "second", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		c := outputController(t, first, second)
		c.kubeclientset, c.akvsClient, c.clock, c.recorder = kube, akvs, &Clock{}, record.NewFakeRecorder(10)
		c.vaultService = &fakevault.AkvsService{FakeSecret: step.value}
		if err := c.syncAzureKeyVault(ns + "/" + step.name); err != nil {
			t.Fatal(err)
		}
		out, err := secrets.Get(ctx, "shared", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if original == "" {
			original = string(out.UID)
		}
		if string(out.UID) != original || !isOwnedBy(out, first) || string(out.Data["clientId"]) != "a" {
			t.Fatal("shared Secret or sibling changed")
		}
		if step.name == "second" && (!isOwnedBy(out, second) || string(out.Data["clientToken"]) != step.value || len(out.OwnerReferences) != 2) {
			t.Fatal("second key was not rotated in place")
		}
	}
}

func TestKindExpiredCertificate(t *testing.T) {
	kube, _, ns := kindClients(t)
	ctx := t.Context()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	root, err := cert.NewSelfSignedCACert(cert.Config{CommonName: "test", NotBefore: time.Now().Add(-4 * time.Hour)}, key)
	if err != nil {
		t.Fatal(err)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	priv := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	issuer, err := podcert.LoadIssuer(crt, priv)
	if err != nil {
		t.Fatal(err)
	}
	ca := &corev1.Secret{Data: map[string][]byte{"tls.crt": crt, "tls.key": priv}}
	name := podcert.SecretName(priv, ns, "one")
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "test", Labels: map[string]string{podcert.RequestLabel: "one"}}, Spec: corev1.PodSpec{
		SchedulingGates: []corev1.PodSchedulingGate{{Name: "test.local/hold"}},
		Containers:      []corev1.Container{{Name: "test", Image: "registry.k8s.io/pause:3.10", VolumeMounts: []corev1.VolumeMount{{Name: podcert.Volume, MountPath: "/cert"}}}},
		Volumes:         []corev1.Volume{{Name: podcert.Volume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: name}}}},
	}}
	p, err = kube.CoreV1().Pods(ns).Create(ctx, p, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pod:" + string(p.UID)}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	secrets := kube.CoreV1().Secrets(ns)
	s, err := secrets.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, OwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "Pod", Name: p.Name, UID: p.UID}}}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"ca.crt": crt, "tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "tls.key": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(leafKey)})}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c := Controller{kubeclientset: kube}
	if err := c.renewCertificate(ctx, s, ca, issuer, time.Now()); err != nil {
		t.Fatal(err)
	}
	updated, err := secrets.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(updated.Data["tls.crt"], updated.Data["tls.key"])
	if err != nil {
		t.Fatal(err)
	}
	if updated.UID != s.UID || updated.ResourceVersion == s.ResourceVersion || !bytes.Equal(s.Data["tls.crt"], updated.Data[podcert.PreviousCertificate]) || pair.Leaf.CheckSignatureFrom(root) != nil || pair.Leaf.Subject.CommonName != leaf.Subject.CommonName || !pair.Leaf.NotAfter.After(time.Now()) {
		t.Fatal("failed expired certificate recovery")
	}
}
