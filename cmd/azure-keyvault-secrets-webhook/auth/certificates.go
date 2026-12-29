package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s/podcert"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"
)

const certificateRequest = podcert.RequestLabel

var certificateDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "akv2k8s_pod_certificate_duration_seconds",
	Help:    "Time spent issuing a Pod certificate or submitting the Secret create request.",
	Buckets: prometheus.ExponentialBuckets(0.001, 2, 15),
}, []string{"stage"})

// RequestCertificate only mutates the admission response. Dry runs and rejected
// admissions never reach the Pod watch and therefore leave no Secret behind.
func (a *AuthService) RequestCertificate(pod *corev1.Pod, namespace string) string {
	if pod.Labels == nil {
		pod.Labels = make(map[string]string)
	}
	id := string(uuid.NewUUID())
	pod.Labels[certificateRequest] = id
	return podcert.SecretName(a.caKey, namespace, id)
}

func (a *AuthService) ensureCertificate(ctx context.Context, pod *corev1.Pod) error {
	if name := podcert.RequestedName(pod, a.caKey); name != "" {
		secrets := a.kubeclient.CoreV1().Secrets(pod.Namespace)
		// On a fresh Pod the kubelet is racing us to mount the volume. Create
		// directly; Kubernetes arbitrates concurrent creates atomically. Avoid
		// reissuing certificates for running Pods on a controller restart.
		if pod.Status.Phase != corev1.PodPending {
			if _, err := secrets.Get(ctx, name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
				return err
			}
		}
		start := time.Now()
		secret, err := a.newPodSecret(pod, name)
		certificateDuration.WithLabelValues("issue").Observe(time.Since(start).Seconds())
		if err != nil {
			return err
		}
		start = time.Now()
		_, err = secrets.Create(ctx, secret, metav1.CreateOptions{})
		certificateDuration.WithLabelValues("create").Observe(time.Since(start).Seconds())
		// All webhook replicas may observe the same Pod. Never replace a Secret.
		if apierrors.IsAlreadyExists(err) {
			return nil
		}
		return err
	}
	return nil
}

// StartCertificateController waits for the initial list before admitting Pods.
// The required Secret volume keeps kubelet from starting containers until the
// certificate is available. On restart the initial list recovers missed creates.
func (a *AuthService) StartCertificateController(ctx context.Context, namespace string) error {
	informer := coreinformers.NewFilteredPodInformer(a.kubeclient, namespace, 0, cache.Indexers{}, func(opts *metav1.ListOptions) {
		opts.LabelSelector = certificateRequest
	})
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	enqueue := func(obj any) {
		if key, err := cache.MetaNamespaceKeyFunc(obj); err == nil {
			queue.Add(key)
		}
	}
	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: enqueue,
		UpdateFunc: func(old, current any) {
			// A relist can report a same-name replacement as an update.
			if old.(*corev1.Pod).UID != current.(*corev1.Pod).UID {
				enqueue(current)
			}
		},
	})
	if err != nil {
		queue.ShutDown()
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	context.AfterFunc(ctx, queue.ShutDown)
	go informer.Run(ctx.Done())
	syncCtx, stop := context.WithTimeout(ctx, time.Minute)
	defer stop()
	if !cache.WaitForCacheSync(syncCtx.Done(), informer.HasSynced) {
		cancel()
		return fmt.Errorf("sync certificate Pod watch: %w", syncCtx.Err())
	}
	go func() {
		defer cancel()
		for {
			key, shutdown := queue.Get()
			if shutdown {
				return
			}
			obj, exists, err := informer.GetStore().GetByKey(key)
			if err == nil && exists {
				err = a.ensureCertificate(ctx, obj.(*corev1.Pod))
			}
			if err != nil {
				klog.ErrorS(err, "failed to provision Pod certificate", "pod", key)
				queue.AddRateLimited(key)
			} else {
				queue.Forget(key)
			}
			queue.Done(key)
		}
	}()
	return nil
}
