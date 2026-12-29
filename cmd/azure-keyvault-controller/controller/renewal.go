package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s/podcert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/klog/v2"
)

const renewBefore = 30 * 24 * time.Hour

// Only the controller can update Secrets. The webhook remains create-only.
// Scan the existing informer cache, not the API, and re-read the issuer each
// pass so an old controller cannot sign indefinitely with a replaced CA.
func (c *Controller) startRenewal(stop <-chan struct{}) {
	name, ns := os.Getenv("AKV2K8S_CLIENT_CA_SECRET"), os.Getenv("RUNTIME_NAMESPACE")
	if name == "" || ns == "" {
		return
	}
	go wait.UntilWithContext(wait.ContextForChannel(stop), func(ctx context.Context) {
		ca, err := c.secretsLister.Secrets(ns).Get(name)
		if err != nil {
			klog.ErrorS(err, "cannot load Pod certificate CA")
			return
		}
		issuer, err := podcert.LoadIssuer(ca.Data[corev1.TLSCertKey], ca.Data[corev1.TLSPrivateKeyKey])
		if err != nil {
			klog.ErrorS(err, "invalid Pod certificate CA")
			return
		}
		secrets, err := c.secretsLister.List(labels.Everything())
		if err != nil {
			klog.ErrorS(err, "cannot read cached Pod certificates")
			return
		}
		for _, s := range secrets {
			if ctx.Err() != nil {
				return
			}
			if err := c.renewCertificate(ctx, s, ca, issuer, time.Now()); err != nil {
				klog.ErrorS(err, "Pod certificate renewal failed", "secret", klog.KObj(s))
			}
		}
	}, time.Hour)
}

func (c *Controller) renewCertificate(ctx context.Context, s, ca *corev1.Secret, issuer tls.Certificate, now time.Time) error {
	if s.Type != corev1.SecretTypeTLS || !strings.HasPrefix(s.Name, podcert.Prefix) || s.DeletionTimestamp != nil ||
		len(s.OwnerReferences) != 1 || s.ResourceVersion == "" || s.UID == "" || !bytes.Equal(s.Data["ca.crt"], ca.Data[corev1.TLSCertKey]) {
		return nil
	}
	owner := s.OwnerReferences[0]
	if owner.Kind != "Pod" || owner.APIVersion != "v1" || owner.Name == "" || owner.UID == "" {
		return nil
	}
	block, _ := pem.Decode(s.Data[corev1.TLSCertKey])
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.NotAfter.After(now.Add(renewBefore)) || leaf.IsCA || leaf.Subject.CommonName != "pod:"+string(owner.UID) ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.CheckSignatureFrom(issuer.Leaf) != nil {
		return nil
	}
	// A replacement cannot outlive the CA. Do not churn Secrets on every scan.
	if !issuer.Leaf.NotAfter.After(leaf.NotAfter) {
		return fmt.Errorf("rotate the expiring client CA and recreate injected Pods")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pod, err := c.kubeclientset.CoreV1().Pods(s.Namespace).Get(ctx, owner.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if pod.UID != owner.UID || podcert.RequestedName(pod, ca.Data[corev1.TLSPrivateKeyKey]) != s.Name {
		return nil
	}
	next, err := podcert.Issue(pod.UID, ca.Data[corev1.TLSCertKey], issuer)
	if err != nil {
		return err
	}
	updated := s.DeepCopy()
	updated.Data[podcert.PreviousCertificate] = s.Data[corev1.TLSCertKey]
	updated.Data[corev1.TLSCertKey] = next.Crt
	updated.Data[corev1.TLSPrivateKeyKey] = next.Key
	_, err = c.kubeclientset.CoreV1().Secrets(s.Namespace).Update(ctx, updated, metav1.UpdateOptions{})
	if err == nil {
		klog.InfoS("renewed Pod certificate", "pod", klog.KObj(pod))
	}
	return err
}
