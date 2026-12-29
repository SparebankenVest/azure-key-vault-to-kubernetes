package auth

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s/podcert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type podData struct {
	name      string
	namespace string
}

const ClientCertVolume = podcert.Volume

func (a AuthService) authorizeClient(r *http.Request, target podData) error {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return fmt.Errorf("verified client certificate required")
	}
	pod, err := authorizedPod(r.Context(), a.kubeclient, target)
	if err != nil {
		return err
	}
	for _, v := range pod.Spec.Volumes {
		if v.Name != ClientCertVolume || v.Secret == nil || !strings.HasPrefix(v.Secret.SecretName, "akv2k8s-") {
			continue
		}
		// A copied volume reference cannot transfer a Pod-bound certificate.
		// Legacy certificates have an admission UUID instead of a Pod identity.
		cn := r.TLS.VerifiedChains[0][0].Subject.CommonName
		bound := strings.HasPrefix(cn, "pod:")
		if !bound && pod.Labels[podcert.RequestLabel] != "" {
			return fmt.Errorf("Pod-bound certificate required")
		}
		if bound && (cn != "pod:"+string(pod.UID) || podcert.RequestedName(pod, a.caKey) != v.Secret.SecretName) {
			return fmt.Errorf("client certificate belongs to another pod")
		}
		secret, err := a.kubeclient.CoreV1().Secrets(target.namespace).Get(r.Context(), v.Secret.SecretName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if secret.Type != corev1.SecretTypeTLS || secret.DeletionTimestamp != nil {
			break
		}
		if bound {
			if len(secret.OwnerReferences) != 1 {
				break
			}
			owner := secret.OwnerReferences[0]
			if owner.APIVersion != "v1" || owner.Kind != "Pod" || owner.UID != pod.UID || owner.Name != pod.Name {
				break
			}
		}
		block, _ := pem.Decode(secret.Data[corev1.TLSCertKey])
		if block == nil || block.Type != "CERTIFICATE" {
			break
		}
		if bytes.Equal(block.Bytes, r.TLS.VerifiedChains[0][0].Raw) {
			return nil
		}
		// A kubelet may still project the previous valid pair for a short time.
		// TLS already verified its chain/expiry and the Pod UID was checked above.
		if bound && previousCertificateMatches(secret, block.Bytes, r.TLS.VerifiedChains[0][0].Raw, time.Now()) {
			return nil
		}
		break
	}
	return fmt.Errorf("client certificate does not match pod volume")
}

func previousCertificateMatches(s *corev1.Secret, current, presented []byte, now time.Time) bool {
	previous, _ := pem.Decode(s.Data[podcert.PreviousCertificate])
	if previous == nil || previous.Type != "CERTIFICATE" || !bytes.Equal(previous.Bytes, presented) {
		return false
	}
	leaf, err := x509.ParseCertificate(current)
	return err == nil && !now.Before(leaf.NotBefore) && now.Before(leaf.NotBefore.Add(6*time.Minute))
}

func CheckNamespace(ctx context.Context, clientset kubernetes.Interface, namespace string) error {
	ns, err := clientset.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get namespace: %w", err)
	}
	label, value := os.Getenv("AKV2K8S_NAMESPACE_LABEL"), os.Getenv("AKV2K8S_NAMESPACE_VALUE")
	if label == "" {
		label = "azure-key-vault-env-injection"
	}
	if value == "" {
		value = "enabled"
	}
	if ns.Labels[label] != value {
		return fmt.Errorf("env-injection not enabled for namespace")
	}
	return nil
}

func authorizedPod(ctx context.Context, clientset kubernetes.Interface, podData podData) (*corev1.Pod, error) {
	if err := CheckNamespace(ctx, clientset, podData.namespace); err != nil {
		return nil, err
	}

	pod, err := clientset.CoreV1().Pods(podData.namespace).Get(ctx, podData.name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get pod: %w", err)
	}
	if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
		return nil, fmt.Errorf("pod is no longer active")
	}

	containerHasInjectorCmd := false
	for _, container := range pod.Spec.Containers {
		if len(container.Command) > 0 && container.Command[0] == "/azure-keyvault/azure-keyvault-env" {
			containerHasInjectorCmd = true
			break
		}
	}

	if !containerHasInjectorCmd {
		return nil, fmt.Errorf("no container has env-injector command")
	}

	hasEnvInjectorInitContainer := false
	for _, initContainer := range pod.Spec.InitContainers {
		if initContainer.Name == "copy-azurekeyvault-env" {
			hasEnvInjectorInitContainer = true
			break
		}
	}

	if !hasEnvInjectorInitContainer {
		return nil, fmt.Errorf("pod has no env-injector initContainer")
	}

	return pod, nil
}
