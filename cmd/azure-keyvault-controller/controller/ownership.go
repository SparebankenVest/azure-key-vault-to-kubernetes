package controller

import (
	"fmt"

	akv "github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/k8s/apis/azurekeyvault/v2beta1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func isAKVSRef(ref metav1.OwnerReference) bool {
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	return err == nil && gv.Group == akv.SchemeGroupVersion.Group && gv.Version != "" &&
		ref.Kind == "AzureKeyVaultSecret" && ref.Name != "" && ref.UID != ""
}

func isOwnedBy(obj metav1.Object, owner metav1.Object) bool {
	if obj == nil || obj.GetNamespace() != owner.GetNamespace() {
		return false
	}
	for _, ref := range obj.GetOwnerReferences() {
		if isAKVSRef(ref) && ref.Name == owner.GetName() && ref.UID == owner.GetUID() {
			return true
		}
	}
	return false
}

// Only explicit, disjoint keys can be shared. A dynamic multi-key output or
// a typed Secret needs exclusive ownership because its keys are not known here.
func outputTarget(obj metav1.Object, owner *akv.AzureKeyVaultSecret) (name, sharedKey string) {
	switch out := obj.(type) {
	case *corev1.Secret:
		name = owner.Spec.Output.Secret.Name
		if out.Type == corev1.SecretTypeOpaque && determineSecretType(owner) == corev1.SecretTypeOpaque {
			sharedKey = owner.Spec.Output.Secret.DataKey
		}
	case *corev1.ConfigMap:
		name, sharedKey = owner.Spec.Output.ConfigMap.Name, owner.Spec.Output.ConfigMap.DataKey
	}
	if owner.Spec.Vault.Object.Type == akv.AzureKeyVaultObjectTypeMultiKeyValueSecret {
		sharedKey = ""
	}
	return name, sharedKey
}

// authorizeOutput checks the same resource version that will be sent to Update.
// A new writer may join an AKVS-managed output, but cannot claim existing data.
func (c *Controller) authorizeOutput(obj metav1.Object, owner *akv.AzureKeyVaultSecret) error {
	name, key := outputTarget(obj, owner)
	refs := obj.GetOwnerReferences()
	denied := fmt.Errorf("cannot verify ownership of output %s/%s for AzureKeyVaultSecret %s", obj.GetNamespace(), obj.GetName(), owner.Name)
	if owner.UID == "" || name == "" || name != obj.GetName() || owner.Namespace != obj.GetNamespace() ||
		obj.GetDeletionTimestamp() != nil || len(refs) == 0 {
		return denied
	}
	owned := isOwnedBy(obj, owner)
	if owned && len(refs) == 1 {
		return nil
	}
	if key == "" {
		return denied
	}
	for _, ref := range refs {
		if !isAKVSRef(ref) {
			return denied
		}
		if ref.Name == owner.Name {
			if ref.UID != owner.UID {
				return denied
			}
			continue
		}
		peer, err := c.azureKeyVaultSecretLister.AzureKeyVaultSecrets(owner.Namespace).Get(ref.Name)
		if err != nil {
			return fmt.Errorf("%w: resolve co-owner %s: %w", denied, ref.Name, err)
		}
		peerTarget, peerKey := outputTarget(obj, peer)
		if peer.UID != ref.UID || peerTarget != name || peerKey == "" || peerKey == key {
			return denied
		}
	}
	if !owned {
		switch output := obj.(type) {
		case *corev1.Secret:
			if _, exists := output.Data[key]; exists {
				return denied
			}
		case *corev1.ConfigMap:
			_, text := output.Data[key]
			_, binary := output.BinaryData[key]
			if text || binary {
				return denied
			}
		}
	}
	return nil
}

func (c *Controller) prepareOutputUpdate(obj metav1.Object, owner *akv.AzureKeyVaultSecret, keys []string) error {
	if err := c.authorizeOutput(obj, owner); err != nil {
		return err
	}
	owned := isOwnedBy(obj, owner)
	if !owned || len(obj.GetOwnerReferences()) > 1 {
		_, key := outputTarget(obj, owner)
		if len(keys) != 1 || keys[0] != key {
			return fmt.Errorf("shared output %s/%s requires a single declared dataKey", owner.Namespace, obj.GetName())
		}
	}
	if !owned {
		ref := newOwnerRef(owner, akv.SchemeGroupVersion.WithKind("AzureKeyVaultSecret"))
		obj.SetOwnerReferences(append(obj.GetOwnerReferences(), *ref))
	}
	return nil
}
