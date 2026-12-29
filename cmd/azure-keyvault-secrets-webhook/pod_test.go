package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/cmd/azure-keyvault-secrets-webhook/auth"
	cmp "github.com/google/go-cmp/cmp"
	"github.com/spf13/viper"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	fake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/util/cert"
)

func TestInjectionControls(t *testing.T) {
	for _, name := range []string{"SETTING", "ENV_INJECTOR_POD_NAME", "ENV_INJECTOR_AUTH_SERVICE", "ENV_INJECTOR_SKIP_ARGS_VALIDATION"} {
		pod := &corev1.Pod{}
		pod.Spec.Containers = []corev1.Container{{Name: "test", Env: []corev1.EnvVar{{Name: "SETTING", Value: "key@azurekeyvault"}, {Name: name, Value: "other"}}}}
		if err := (podWebHook{}).mutatePodSpec(t.Context(), pod); err == nil {
			t.Errorf("accepted conflicting %s", name)
		}
	}
}

func TestCertificateAdmission(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	initConfig()
	dir := t.TempDir()
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := cert.NewSelfSignedCACert(cert.Config{CommonName: "test CA"}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(issuer)})
	for name, data := range map[string][]byte{"tls.crt": crt, "tls.key": key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	viper.Set("ca_cert_dir", dir)
	client := fake.NewSimpleClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "akv2k8s-app", Namespace: "test"}})
	service, err := auth.NewAuthService(client, nil)
	if err != nil {
		t.Fatal(err)
	}
	wh := podWebHook{namespace: "test", clientset: client, useAuthService: true, authService: service, injectorDir: "/azure-keyvault"}
	template := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{GenerateName: "app-", OwnerReferences: []metav1.OwnerReference{{Name: "app-rs"}}}}
	template.Spec.Containers = []corev1.Container{{Name: "app", Command: []string{"app"}}}
	if err := wh.mutatePodSpec(context.Background(), template.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "SETTING", Value: "setting@azurekeyvault"}}
	if err := wh.mutatePodSpec(context.Background(), template.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	if len(client.Actions()) != 0 {
		t.Fatal("dry run or uninjected pod accessed Kubernetes")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := map[string]bool{"akv2k8s-app": true}
	for i := 0; i < 2; i++ {
		pod := template.DeepCopy()
		if err := wh.mutatePodSpec(context.Background(), pod); err != nil {
			t.Fatal(err)
		}
		var name string
		for _, v := range pod.Spec.Volumes {
			if v.Name == auth.ClientCertVolume {
				name = v.Secret.SecretName
			}
		}
		if name == "" || seen[name] {
			t.Fatalf("missing or reused certificate Secret %q", name)
		}
		seen[name] = true
		if _, err := client.CoreV1().Secrets("test").Get(ctx, name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("certificate created before Pod persistence: %v", err)
		}
		pod.Name, pod.Namespace, pod.UID = fmt.Sprintf("app-%d", i), "test", types.UID(fmt.Sprintf("uid-%d", i))
		if _, err := client.CoreV1().Pods("test").Create(ctx, pod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		// First Pod is recovered by the initial list; the second arrives via watch.
		if i == 0 {
			if err := service.StartCertificateController(ctx, "test"); err != nil {
				t.Fatal(err)
			}
		}
		var secret *corev1.Secret
		err := wait.PollUntilContextTimeout(ctx, 20*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			var err error
			secret, err = client.CoreV1().Secrets("test").Get(ctx, name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return err == nil, err
		})
		if err != nil {
			t.Fatal(err)
		}
		want := []metav1.OwnerReference{{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID}}
		if diff := cmp.Diff(want, secret.OwnerReferences); diff != "" {
			t.Fatalf("certificate must be collected with its Pod (-want +got): %s", diff)
		}
		block, _ := pem.Decode(secret.Data[corev1.TLSCertKey])
		if block == nil {
			t.Fatal("missing client certificate")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil || leaf.Subject.CommonName != "pod:"+string(pod.UID) {
			t.Fatalf("certificate not bound to persisted Pod: %v", err)
		}
	}
	for _, action := range client.Actions() {
		if action.GetResource().Resource == "secrets" && action.GetVerb() != "create" && action.GetVerb() != "get" {
			t.Fatalf("unexpected operation: %s", action.GetVerb())
		}
	}
}

func TestGetInitContainersIncludesResources(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	initConfig()

	pw := podWebHook{
		injectorDir: "/azure-keyvault/",
	}

	got := pw.getInitContainers()
	if len(got) != 1 {
		t.Fatalf("expected 1 init container, got %d", len(got))
	}

	resources := got[0].Resources
	if cpu := resources.Requests.Cpu(); cpu == nil || cpu.Cmp(resource.MustParse("5m")) != 0 {
		t.Fatalf("expected cpu request 5m, got %v", cpu)
	}
	if memory := resources.Requests.Memory(); memory == nil || memory.Cmp(resource.MustParse("32Mi")) != 0 {
		t.Fatalf("expected memory request 32Mi, got %v", memory)
	}
	if memory := resources.Limits.Memory(); memory == nil || memory.Cmp(resource.MustParse("32Mi")) != 0 {
		t.Fatalf("expected memory limit 32Mi, got %v", memory)
	}
	if _, ok := resources.Limits[corev1.ResourceCPU]; ok {
		t.Fatalf("expected no cpu limit, got %v", resources.Limits[corev1.ResourceCPU])
	}
}

func TestMutateContainers(t *testing.T) {
	t.SkipNow()

	pw := podWebHook{
		clientset: fake.NewSimpleClientset(),
		namespace: "my-namespace",
	}

	pod := corev1.Pod{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name:    "MyContainer",
					Image:   "myimage",
					Command: []string{"/bin/bash"},
					Args:    nil,
					Env: []corev1.EnvVar{
						{
							Name:  "MY_ENV_VAR",
							Value: "myvar@azurekeyvault",
						},
					},
				},
			},
			InitContainers: []corev1.Container{
				{
					Name:    "MyInitContainer",
					Image:   "myimage",
					Command: []string{"/bin/bash"},
					Args:    nil,
					Env: []corev1.EnvVar{
						{
							Name:  "MY_ENV_VAR",
							Value: "myvar@azurekeyvault",
						},
					},
				},
			},
		},
	}

	cmd := fmt.Sprintf("cp /usr/local/bin/%s %s", injectorExecutable, config.injectorDir)
	wantedPod := corev1.Pod{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name:    "MyContainer",
					Image:   "myimage",
					Command: []string{"azure-keyvault-env"},
					Args:    []string{"/bin/bash"},
					Env: []corev1.EnvVar{
						{
							Name:  "MY_ENV_VAR",
							Value: "myvar@azurekeyvault",
						},
						{
							Name:  "ENV_INJECTOR_ARGS_SIGNATURE",
							Value: "bWh6TzFkUjVhWlk0ck1oaGw5YVN1NVltS2tManJKOWwzcFNyVnlYSSs4UlVPOWxrKzRtdUZ4dnhhM3o5WUxBWmZscUd1dlVhVC9YcGRlVjRGeDBWSWUvRmplbExxRUN5czRadWU3ODJQS29kQUFIQkVWWHh3eVlZdGFYd2dTOWx5VGsxNGdSRHJpN3BIZ2gybk5RcUdBZlltWkg4WGpoWkZnNnM5eUsyNlBBdDZlY2l1U0FhRFBWWHZhelpkZHlh",
						},
						{
							Name:  "ENV_INJECTOR_ARGS_KEY",
							Value: "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBM1JwZ09CYkVidENmTWNUQnJzdEwKaHRIMXdEbENMRkxNaUE2UnBCZ2h2R3V0ZFNOVU1Kb0p3bWJ0eGtFeUUxM2J3akRIM0dOSms2MGZYUnRSYitNWQpJUVR4d3BxdXJFWnRFMGRENkY4c3BjaFFRblQrWlJO",
						},
						{
							Name:  "ENV_INJECTOR_USE_AUTH_SERVICE",
							Value: "false",
						},
					},
				},
			},
			InitContainers: []corev1.Container{
				{
					Name:            "copy-azurekeyvault-env",
					Image:           "",
					ImagePullPolicy: corev1.PullIfNotPresent,
					Command:         []string{"sh", "-c", cmd},
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      initContainerVolumeName,
							MountPath: config.injectorDir,
						},
					},
				},
				{
					Name:    "MyInitContainer",
					Image:   "myimage",
					Command: []string{"azure-keyvault-env"},
					Args:    []string{"/bin/bash"},
					Env: []corev1.EnvVar{
						{
							Name:  "MY_ENV_VAR",
							Value: "myvar@azurekeyvault",
						},
						{
							Name:  "ENV_INJECTOR_ARGS_SIGNATURE",
							Value: "bWh6TzFkUjVhWlk0ck1oaGw5YVN1NVltS2tManJKOWwzcFNyVnlYSSs4UlVPOWxrKzRtdUZ4dnhhM3o5WUxBWmZscUd1dlVhVC9YcGRlVjRGeDBWSWUvRmplbExxRUN5czRadWU3ODJQS29kQUFIQkVWWHh3eVlZdGFYd2dTOWx5VGsxNGdSRHJpN3BIZ2gybk5RcUdBZlltWkg4WGpoWkZnNnM5eUsyNlBBdDZlY2l1U0FhRFBWWHZhelpkZHlh",
						},
						{
							Name:  "ENV_INJECTOR_ARGS_KEY",
							Value: "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBM1JwZ09CYkVidENmTWNUQnJzdEwKaHRIMXdEbENMRkxNaUE2UnBCZ2h2R3V0ZFNOVU1Kb0p3bWJ0eGtFeUUxM2J3akRIM0dOSms2MGZYUnRSYitNWQpJUVR4d3BxdXJFWnRFMGRENkY4c3BjaFFRblQrWlJO",
						},
						{
							Name:  "ENV_INJECTOR_USE_AUTH_SERVICE",
							Value: "false",
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: keyVaultEnvVolumeName,
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium: corev1.StorageMediumMemory,
						},
					},
				},
			},
		},
	}

	// authSecret := corev1.Secret{
	// 	ObjectMeta: v1.ObjectMeta{
	// 		Name:      "myAuthSecret",
	// 		Namespace: ns,
	// 	},
	// 	StringData: map[string]string{"secret": "my secret"},
	// }

	err := pw.mutatePodSpec(context.Background(), &pod) //mutateContainers(kubeClient, podSpec.Containers, &podSpec, ns, &authSecret)
	if err != nil {
		t.Error(err)
	}

	// if !mutated {
	// 	t.Error("Pod not mutated")
	// }

	if !cmp.Equal(pod, wantedPod) {
		t.Errorf("mutatingWebhook.mutateContainers() = diff %v", cmp.Diff(pod, wantedPod))
	}

	// got, err := mw.mutateContainers(context.Background(), tt.args.containers, tt.args.podSpec, tt.args.vaultConfig, tt.args.ns)
	// if (err != nil) != tt.wantErr {
	// 	t.Errorf("mutatingWebhook.mutateContainers() error = %v, wantErr %v", err, tt.wantErr)
	// 	return
	// }
	// if got != tt.mutated {
	// 	t.Errorf("mutatingWebhook.mutateContainers() = %v, want %v", got, tt.mutated)
	// }
	// if !cmp.Equal(tt.args.containers, tt.wantedContainers) {
	// 	t.Errorf("mutatingWebhook.mutateContainers() = diff %v", cmp.Diff(tt.args.containers, tt.wantedContainers))
	// }
}
