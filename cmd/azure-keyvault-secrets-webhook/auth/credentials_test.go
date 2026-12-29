package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s/podcert"
	"github.com/gorilla/mux"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestCertificateRequestScope(t *testing.T) {
	client := fake.NewSimpleClientset()
	a := AuthService{kubeclient: client, caKey: []byte("test installation")}
	pod := createPod("app", "test", false)
	pod.UID = "one"
	name := a.RequestCertificate(pod, pod.Namespace)
	pod.Spec.Volumes = []corev1.Volume{{Name: ClientCertVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: name}}}}
	for _, change := range []func(*corev1.Pod){
		func(p *corev1.Pod) { p.Namespace = "other" },
		func(p *corev1.Pod) { p.Labels[certificateRequest] = "different" },
		func(p *corev1.Pod) { p.Spec.Volumes[0].Secret.SecretName = "akv2k8s-unrelated" },
		func(p *corev1.Pod) { p.UID = "" },
		func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded },
		func(p *corev1.Pod) { now := metav1.Now(); p.DeletionTimestamp = &now },
	} {
		invalid := pod.DeepCopy()
		change(invalid)
		if err := a.ensureCertificate(context.Background(), invalid); err != nil || len(client.Actions()) != 0 {
			t.Fatalf("invalid request reached provisioning: %v, %v", err, client.Actions())
		}
	}
	client = fake.NewSimpleClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pod.Namespace}})
	a.kubeclient = client
	if err := a.ensureCertificate(context.Background(), pod); err != nil || len(client.Actions()) != 1 || client.Actions()[0].GetVerb() != "get" {
		t.Fatalf("existing Secret must not be changed: %v, %v", err, client.Actions())
	}
}

func TestPendingCertificateCreateRace(t *testing.T) {
	ca, key := testIssuer(t)
	issuer, err := podcert.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	client := fake.NewSimpleClientset()
	a := AuthService{kubeclient: client, caKey: key, caCert: ca, issuer: issuer}
	pod := createPod("app", "test", false)
	pod.UID, pod.Status.Phase = "one", corev1.PodPending
	name := a.RequestCertificate(pod, pod.Namespace)
	pod.Spec.Volumes = []corev1.Volume{{Name: ClientCertVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: name}}}}
	// Both replicas can see the same Pending Pod before kubelet mounts it.
	for range 2 {
		if err := a.ensureCertificate(t.Context(), pod); err != nil {
			t.Fatal(err)
		}
	}
	if len(client.Actions()) != 2 {
		t.Fatalf("expected two competing creates, got %d operations", len(client.Actions()))
	}
	for _, action := range client.Actions() {
		if action.GetVerb() != "create" {
			t.Fatalf("unexpected operation on Pending Pod: %s", action.GetVerb())
		}
	}
}

func TestLegacyValidationNeverAccessesKubernetes(t *testing.T) {
	client := fake.NewSimpleClientset()
	a := AuthService{kubeclient: client}
	router := mux.NewRouter()
	router.HandleFunc("/auth/{namespace}/{pod}", a.AuthValidateHandler)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, "/auth/test/app?secret=unrelated", nil))
		if method == http.MethodGet && w.Code != http.StatusOK || method == http.MethodPost && w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s: status %d", method, w.Code)
		}
	}
	if len(client.Actions()) != 0 {
		t.Fatal("HTTP validation contacted Kubernetes")
	}
}

func TestAuthorizeRenewalOverlap(t *testing.T) {
	ca, key := testIssuer(t)
	issuer, err := podcert.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	ns := createNewNamespace("dev", true)
	pod := createPod("app", ns.Name, false)
	pod.UID = "abc"
	a := AuthService{caCert: ca, caKey: key, issuer: issuer}
	name := a.RequestCertificate(pod, ns.Name)
	pod.Spec.Volumes = []corev1.Volume{{Name: ClientCertVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: name}}}}
	old, err := a.newPodSecret(pod, name)
	if err != nil {
		t.Fatal(err)
	}
	next, err := a.newPodSecret(pod, name)
	if err != nil {
		t.Fatal(err)
	}
	next.Data[podcert.PreviousCertificate] = old.Data[corev1.TLSCertKey]
	parse := func(s *corev1.Secret) *x509.Certificate {
		block, _ := pem.Decode(s.Data[corev1.TLSCertKey])
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	before, after := parse(old), parse(next)
	if previousCertificateMatches(next, after.Raw, before.Raw, after.NotBefore.Add(7*time.Minute)) {
		t.Fatal("accepted previous certificate after overlap")
	}
	target := podData{name: pod.Name, namespace: ns.Name}
	for _, tc := range []struct {
		name   string
		change func(*corev1.Namespace, *corev1.Pod, *corev1.Secret)
		valid  bool
	}{
		{"valid", nil, true},
		{"namespace disabled", func(n *corev1.Namespace, p *corev1.Pod, s *corev1.Secret) { n.Labels = nil }, false},
		{"different Pod", func(n *corev1.Namespace, p *corev1.Pod, s *corev1.Secret) { p.UID = "replacement" }, false},
		{"different owner", func(n *corev1.Namespace, p *corev1.Pod, s *corev1.Secret) { s.OwnerReferences[0].UID = "other" }, false},
		{"unmounted", func(n *corev1.Namespace, p *corev1.Pod, s *corev1.Secret) { p.Spec.Volumes = nil }, false},
		{"old request", func(n *corev1.Namespace, p *corev1.Pod, s *corev1.Secret) { p.Labels = nil }, false},
		{"terminated", func(n *corev1.Namespace, p *corev1.Pod, s *corev1.Secret) { p.Status.Phase = corev1.PodSucceeded }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, p, s := ns.DeepCopy(), pod.DeepCopy(), next.DeepCopy()
			if tc.change != nil {
				tc.change(n, p, s)
			}
			a.kubeclient = fake.NewSimpleClientset(n, p, s)
			for _, leaf := range []*x509.Certificate{before, after} {
				r := httptest.NewRequest(http.MethodGet, "/", nil)
				r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, issuer.Leaf}}}
				if err := a.authorizeClient(r, target); (err == nil) != tc.valid {
					t.Fatalf("unexpected authorization: %v", err)
				}
			}
		})
	}
}

func TestAuthorizeMountedCertificate(t *testing.T) {
	ns := createNewNamespace("test", true)
	pod := createPod("app", ns.Name, false)
	pod.UID = "current"
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "akv2k8s-app", Namespace: ns.Name},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("mounted")})},
	}
	pod.Spec.Volumes = []corev1.Volume{{Name: ClientCertVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: secret.Name}}}}
	a := AuthService{kubeclient: fake.NewSimpleClientset(ns, pod, secret)}
	target := podData{name: pod.Name, namespace: ns.Name}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if a.authorizeClient(r, target) == nil {
		t.Fatal("accepted unverified client")
	}
	for _, tc := range []struct {
		raw, cn string
		valid   bool
	}{
		{"mounted", "legacy", true},
		{"different", "legacy", false},
		{"mounted", "pod:current", false}, // missing authenticated request and Pod owner
		{"mounted", "pod:previous", false},
	} {
		leaf := &x509.Certificate{Raw: []byte(tc.raw)}
		leaf.Subject.CommonName = tc.cn
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}
		err := a.authorizeClient(r, target)
		if (err == nil) != tc.valid {
			t.Fatalf("%s %s: %v", tc.raw, tc.cn, err)
		}
	}
}
