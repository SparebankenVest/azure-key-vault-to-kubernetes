// Copyright © 2021 Jon Arild Tørresdal
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Note: Code is based on bank-vaults from Banzai Cloud
//       (https://github.com/banzaicloud/bank-vaults)

package registry

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/azure/credentialprovider"
	ecr "github.com/awslabs/amazon-ecr-credential-helper/ecr-login"
	"github.com/google/go-containerregistry/pkg/authn"
	kubeauth "github.com/google/go-containerregistry/pkg/authn/kubernetes"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/google"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"
	"k8s.io/utils/lru"
)

var amazonKeychain = authn.NewKeychainFromHelper(ecr.NewECRHelper(ecr.WithLogger(io.Discard)))

// ImageRegistry is a docker registry
type ImageRegistry interface {
	GetImageConfig(
		ctx context.Context,
		clientset kubernetes.Interface,
		namespace string,
		container *corev1.Container,
		podSpec *corev1.PodSpec,
		opt ImageRegistryOptions) (*v1.Config, error)
}

type ImageRegistryOptions struct{}

type cachedConfig struct {
	config  *v1.Config
	expires time.Time
}

// Registry impl
type Registry struct {
	imageCache         *lru.Cache
	credentialProvider credentialprovider.CredentialProvider
}

// NewRegistry creates and initializes registry
func NewRegistry(credentialProvider credentialprovider.CredentialProvider) ImageRegistry {
	return &Registry{
		imageCache:         lru.New(512),
		credentialProvider: credentialProvider,
	}
}

// IsAllowedToCache checks that information about Docker image can be cached
// base on image name and container PullPolicy
func IsAllowedToCache(container *corev1.Container) bool {
	reference, err := name.ParseReference(container.Image)
	return err == nil && isAllowedToCache(container, reference)
}

func isAllowedToCache(container *corev1.Container, reference name.Reference) bool {
	return container.ImagePullPolicy != corev1.PullAlways && reference.Identifier() != "latest"
}

// GetImageConfig returns entrypoint and command of container
func (r *Registry) GetImageConfig(
	ctx context.Context,
	client kubernetes.Interface,
	namespace string,
	container *corev1.Container,
	podSpec *corev1.PodSpec,
	opt ImageRegistryOptions) (*v1.Config, error) {
	ref, err := name.ParseReference(container.Image)
	if err != nil {
		return nil, fmt.Errorf("failed to parse image reference: %w", err)
	}
	allowToCache := isAllowedToCache(container, ref)
	cacheKey := namespace + "\x00" + podSpec.ServiceAccountName + "\x00" + container.Image
	for _, secret := range podSpec.ImagePullSecrets {
		cacheKey += "\x00" + secret.Name
	}
	if allowToCache {
		if imageConfig, cacheHit := r.imageCache.Get(cacheKey); cacheHit && time.Now().Before(imageConfig.(cachedConfig).expires) {
			klog.InfoS("found image in cache", "image", container.Image)
			return imageConfig.(cachedConfig).config, nil
		}
	}

	containerInfo := containerInfo{
		Namespace:          namespace,
		ServiceAccountName: podSpec.ServiceAccountName,
	}
	for _, imagePullSecret := range podSpec.ImagePullSecrets {
		containerInfo.ImagePullSecrets = append(containerInfo.ImagePullSecrets, imagePullSecret.Name)
	}

	remoteOptions, err := getContainerRegistryRemoteOptions(ctx, client, ref.Context().Registry, containerInfo, opt, r.credentialProvider)
	if err != nil {
		return nil, fmt.Errorf("failed to get remote options: %w", err)
	}

	imageConfig, err := getImageConfig(ref, append(remoteOptions, remote.WithContext(ctx)))
	if imageConfig != nil && allowToCache {
		r.imageCache.Add(cacheKey, cachedConfig{imageConfig, time.Now().Add(5 * time.Minute)})
	}

	return imageConfig, err
}

func trustedRegistry(host string) bool {
	for _, allowed := range strings.Split(os.Getenv("AKV2K8S_TRUSTED_REGISTRIES"), ",") {
		if allowed != "" && strings.EqualFold(strings.TrimSpace(allowed), strings.TrimSuffix(host, ":443")) {
			return true
		}
	}
	return false
}

// A registry chosen in a Pod spec is not permission to use webhook credentials.
func getContainerRegistryRemoteOptions(ctx context.Context, client kubernetes.Interface, registry name.Registry, container containerInfo, opt ImageRegistryOptions, r credentialprovider.CredentialProvider) ([]remote.Option, error) {
	host := registry.RegistryStr()
	klog.InfoS("using registry", "imageRegistry", host)
	if !trustedRegistry(host) {
		return []remote.Option{remote.WithAuth(authn.Anonymous), remote.WithTransport(acrTransport{host: host, inner: remote.DefaultTransport})}, nil
	}

	if r != nil {
		dockerConfigEntry, err := r.GetAcrCredentials(host)
		if err != nil {
			return nil, fmt.Errorf("cannot fetch acr credentials: %w", err)
		}

		if dockerConfigEntry.Password != "" {
			return []remote.Option{
				remote.WithAuth(authn.FromConfig(authn.AuthConfig{IdentityToken: dockerConfigEntry.Password})),
				remote.WithTransport(acrTransport{host: host, inner: remote.DefaultTransport}),
			}, nil
		}
	}
	// Build the non-ACR keychain without k8schain's Azure helper, which
	// performs its own ACR hostname detection and token exchange.
	kubeKeychain, err := kubeauth.New(ctx, client, kubeauth.Options{
		Namespace:          container.Namespace,
		ServiceAccountName: container.ServiceAccountName,
		ImagePullSecrets:   container.ImagePullSecrets,
	})
	if err != nil {
		return nil, err
	}

	options := []remote.Option{
		remote.WithAuthFromKeychain(authn.NewMultiKeychain(kubeKeychain, authn.DefaultKeychain, google.Keychain, amazonKeychain)),
	}

	return options, nil
}

// acrTransport keeps token exchanges and authenticated requests on the
// registry's HTTPS origin, while allowing anonymous blob downloads over HTTPS.
type acrTransport struct {
	host  string
	inner http.RoundTripper
}

func (t acrTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	sameHost := strings.EqualFold(strings.TrimSuffix(t.host, ":443"), strings.TrimSuffix(req.URL.Host, ":443"))
	if req.URL.Scheme != "https" || req.URL.User != nil || (!sameHost &&
		(req.Header.Get("Authorization") != "" || req.Body != nil || (req.Method != http.MethodGet && req.Method != http.MethodHead))) {
		return nil, fmt.Errorf("refusing unsafe ACR registry request to %s", req.URL.Host)
	}
	return t.inner.RoundTrip(req)
}

// getImageConfig downloads the image config from the registry.
func getImageConfig(ref name.Reference, options []remote.Option) (*v1.Config, error) {
	descriptor, err := remote.Get(ref, options...)
	if err != nil {
		return nil, fmt.Errorf("cannot fetch image descriptor: %w", err)
	}

	image, err := descriptor.Image()
	if err != nil {
		return nil, fmt.Errorf("cannot convert image descriptor to v1.Image: %w", err)
	}

	configFile, err := image.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("cannot extract config file of image: %w", err)
	}

	return &v1.Config{Entrypoint: configFile.Config.Entrypoint, Cmd: configFile.Config.Cmd}, nil
}

// containerInfo keeps information retrieved from POD based container definition
type containerInfo struct {
	Namespace          string
	ImagePullSecrets   []string
	ServiceAccountName string
}
