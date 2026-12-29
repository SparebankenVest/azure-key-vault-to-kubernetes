package controller

import (
	"testing"

	akv "github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/k8s/apis/azurekeyvault/v2beta1"
	listers "github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/k8s/client/listers/azurekeyvault/v2beta1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

func outputWriter(name, target, key string) *akv.AzureKeyVaultSecret {
	a := &akv.AzureKeyVaultSecret{ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: name, UID: types.UID("uid-" + name)}}
	a.Spec.Vault.Object.Type = akv.AzureKeyVaultObjectTypeSecret
	a.Spec.Output.Secret = akv.AzureKeyVaultOutputSecret{Name: target, DataKey: key}
	return a
}

func outputController(t *testing.T, writers ...*akv.AzureKeyVaultSecret) *Controller {
	t.Helper()
	index := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, writer := range writers {
		if err := index.Add(writer); err != nil {
			t.Fatal(err)
		}
	}
	return &Controller{azureKeyVaultSecretLister: listers.NewAzureKeyVaultSecretLister(index)}
}

func TestReservedOutputsRejectedBeforeVaultAccess(t *testing.T) {
	c := &Controller{}
	a := outputWriter("writer", "target", "key")
	a.Spec.Output.Secret.Type = corev1.SecretTypeServiceAccountToken
	if _, err := c.getSecretFromKeyVault(a); err == nil {
		t.Fatal("accepted service account token output")
	}
	a.Spec.Output.ConfigMap.Name = "kube-root-ca.crt"
	if _, err := c.getConfigMapFromKeyVault(a); err == nil {
		t.Fatal("accepted reserved ConfigMap")
	}
}

func TestSharedSecretOwnership(t *testing.T) {
	for target, keys := range map[string][]string{
		"wiz-api-token":                  {"clientId", "clientToken"},
		"postgresql-database-connection": {"host", "port", "username", "password"},
	} {
		t.Run(target, func(t *testing.T) {
			var writers []*akv.AzureKeyVaultSecret
			for _, key := range keys {
				writers = append(writers, outputWriter("writer-"+key, target, key))
			}
			c := outputController(t, writers...)
			out := createNewSecret(writers[0], map[string][]byte{keys[0]: []byte("original")})
			out.ResourceVersion = "17"
			out.Annotations = map[string]string{"preserve": "yes"}
			for i, writer := range writers {
				updated, err := c.createNewSecretFromExisting(writer, map[string][]byte{keys[i]: []byte("rotated")}, out)
				if err != nil {
					t.Fatal(err)
				}
				if updated.ResourceVersion != "17" || updated.Annotations["preserve"] != "yes" || len(updated.OwnerReferences) != i+1 {
					t.Fatal("lost metadata or changed ownership incorrectly")
				}
				out = updated
			}
			conflict := writers[0].DeepCopy()
			conflict.Spec.Output.Secret.DataKey = keys[1]
			if _, err := c.createNewSecretFromExisting(conflict, map[string][]byte{keys[1]: []byte("other")}, out); err == nil {
				t.Fatal("writer was allowed to overwrite a sibling's key")
			}
			index := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
			if err := index.Add(out); err != nil {
				t.Fatal(err)
			}
			c.secretsLister = corelisters.NewSecretLister(index)
			c.kubeclientset = fake.NewSimpleClientset(out.DeepCopy())
			if err := c.deleteKubernetesSecretValues(writers[0]); err != nil {
				t.Fatal(err)
			}
			remaining, err := c.kubeclientset.CoreV1().Secrets("test").Get(t.Context(), target, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, exists := remaining.Data[keys[0]]; exists || len(out.Data) != len(keys) {
				t.Fatal("cleanup retained deleted key or changed informer cache")
			}
			for _, key := range keys[1:] {
				if string(remaining.Data[key]) != "rotated" {
					t.Fatal("cleanup lost a sibling key")
				}
			}
		})
	}
}

func TestRejectUnmanagedOutputs(t *testing.T) {
	a := outputWriter("writer", "target", "key")
	a.Spec.Output.ConfigMap = akv.AzureKeyVaultOutputConfigMap{Name: "target", DataKey: "key"}
	c := outputController(t, a)
	ref := createNewSecret(a, nil).OwnerReferences[0]
	stale, foreign := ref, ref
	stale.UID = "old"
	foreign.APIVersion = "other.example/v1"
	for _, refs := range [][]metav1.OwnerReference{nil, {stale}, {foreign}, {ref, foreign}} {
		meta := metav1.ObjectMeta{Name: "target", Namespace: "test", OwnerReferences: refs}
		secret := &corev1.Secret{ObjectMeta: meta, Type: corev1.SecretTypeOpaque}
		cm := &corev1.ConfigMap{ObjectMeta: meta}
		if _, err := c.createNewSecretFromExisting(a, map[string][]byte{"key": []byte("test")}, secret); err == nil {
			t.Fatal("accepted unrelated Secret")
		}
		if _, err := c.createNewConfigMapFromExisting(a, map[string]string{"key": "test"}, cm); err == nil {
			t.Fatal("accepted unrelated ConfigMap")
		}
	}
}

func TestSharedConfigMapPreservesBinaryData(t *testing.T) {
	first, second := outputWriter("first", "", ""), outputWriter("second", "", "")
	first.Spec.Output.ConfigMap = akv.AzureKeyVaultOutputConfigMap{Name: "cm", DataKey: "a"}
	second.Spec.Output.ConfigMap = akv.AzureKeyVaultOutputConfigMap{Name: "cm", DataKey: "b"}
	c := outputController(t, first, second)
	cm := createNewConfigMap(first, map[string]string{"a": "one"})
	cm.BinaryData = map[string][]byte{"binary": []byte("kept")}
	cm.ResourceVersion = "21"
	updated, err := c.createNewConfigMapFromExisting(second, map[string]string{"b": "two"}, cm)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ResourceVersion != "21" || updated.Data["a"] != "one" || updated.Data["b"] != "two" || string(updated.BinaryData["binary"]) != "kept" || len(cm.Data) != 1 {
		t.Fatal("ConfigMap merge lost data or changed the informer cache")
	}
	second.Spec.Output.ConfigMap.DataKey = "binary"
	if _, err := c.createNewConfigMapFromExisting(second, map[string]string{"binary": "other"}, cm); err == nil {
		t.Fatal("claimed existing binary data")
	}
}
