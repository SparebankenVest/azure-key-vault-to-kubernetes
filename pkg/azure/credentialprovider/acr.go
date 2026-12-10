// Copyright © 2020 Sparebanken Vest
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package credentialprovider

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/go-autorest/autorest/azure"
	myazure "github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/azure"
	"github.com/google/go-containerregistry/pkg/name"
	k8sCredentialProvider "github.com/vdemeester/k8s-pkg-credentialprovider"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/klog/v2"
)

func NewAcrDockerProvider(provider CredentialProvider) k8sCredentialProvider.DockerConfigProvider {
	return acrDockerProvider{internalProvider: provider}
}

// acrDockerProvider handles docker credentials for ACR.
type acrDockerProvider struct {
	internalProvider CredentialProvider
}

func (acr acrDockerProvider) Enabled() bool {
	return true
}

func (acr acrDockerProvider) Provide(image string) k8sCredentialProvider.DockerConfig {
	ref, err := name.ParseReference(image)
	if err != nil {
		return nil
	}
	host := ref.Context().Registry.RegistryStr()
	creds, err := acr.internalProvider.GetAcrCredentials(host)
	if err != nil {
		klog.ErrorS(err, "failed to get acr credentials")
		return nil
	}
	if creds.Username == "" {
		return nil
	}
	return k8sCredentialProvider.DockerConfig{host: creds}
}

// GetAcrCredentials exchanges a cloud identity token for a registry credential.
func (c CloudConfigCredentialProvider) GetAcrCredentials(registryHost string) (k8sCredentialProvider.DockerConfigEntry, error) {
	if !isACRLoginServer(registryHost, c.environment) {
		return k8sCredentialProvider.DockerConfigEntry{}, nil
	}

	token, err := getServicePrincipalTokenFromCloudConfig(c.config, c.environment, c.environment.ResourceManagerEndpoint)
	if err != nil {
		return k8sCredentialProvider.DockerConfigEntry{}, err
	}
	return getACRDockerEntryFromARMToken(c.config.TenantID, *c.environment, myazure.NewLegacyTokenCredentialAdal(token), registryHost)
}

func (c EnvironmentCredentialProvider) GetAcrCredentials(registryHost string) (k8sCredentialProvider.DockerConfigEntry, error) {
	env := c.envSettings.Environment
	if !isACRLoginServer(registryHost, &env) {
		return k8sCredentialProvider.DockerConfigEntry{}, nil
	}
	creds, err := getCredentials(c.envSettings, env.ResourceManagerEndpoint)
	if err != nil {
		return k8sCredentialProvider.DockerConfigEntry{}, err
	}
	return getACRDockerEntryFromARMToken(creds.tenantID, env, myazure.NewLegacyTokenCredentialAdal(creds.token), registryHost)
}

func (c AzidentityCredentialProvider) GetAcrCredentials(registryHost string) (k8sCredentialProvider.DockerConfigEntry, error) {
	env := c.envSettings.Environment
	if !isACRLoginServer(registryHost, &env) {
		return k8sCredentialProvider.DockerConfigEntry{}, nil
	}
	creds, err := getCredentialsAzidentity()
	if err != nil {
		return k8sCredentialProvider.DockerConfigEntry{}, err
	}
	return getACRDockerEntryFromARMToken("", env, creds, registryHost)
}

// IsAcrRegistry checks if an image belongs to an ACR registry.
func (c CloudConfigCredentialProvider) IsAcrRegistry(image string) bool {
	ref, err := name.ParseReference(image)
	return err == nil && isACRLoginServer(ref.Context().Registry.RegistryStr(), c.environment)
}

// IsAcrRegistry checks if an image belongs to an ACR registry.
func (c EnvironmentCredentialProvider) IsAcrRegistry(image string) bool {
	ref, err := name.ParseReference(image)
	return err == nil && isACRLoginServer(ref.Context().Registry.RegistryStr(), &c.envSettings.Environment)
}

func getACRDockerEntryFromARMToken(tenantID string, env azure.Environment, token myazure.LegacyTokenCredential, loginServer string) (k8sCredentialProvider.DockerConfigEntry, error) {
	cred := k8sCredentialProvider.DockerConfigEntry{}
	result, err := token.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{strings.TrimRight(env.ResourceManagerEndpoint, "/") + "/.default"}})
	if err != nil {
		return cred, fmt.Errorf("failed to refresh token using resource %s: %w", env.ResourceManagerEndpoint, err)
	}

	directive, err := receiveChallengeFromLoginServer(loginServer)
	if err != nil {
		return cred, fmt.Errorf("failed to receive challenge: %w", err)
	}
	registryRefreshToken, err := performTokenExchange(loginServer, directive, tenantID, result.Token)
	if err != nil {
		return cred, fmt.Errorf("failed to perform token exchange: %w", err)
	}
	return k8sCredentialProvider.DockerConfigEntry{
		Username: dockerTokenLoginUsernameGUID,
		Password: registryRefreshToken,
	}, nil
}

// isACRLoginServer accepts only DNS names on the HTTPS port. The caller passes
// the registry from the parsed image reference, never its repository or tag.
func isACRLoginServer(registryHost string, env *azure.Environment) bool {
	host := strings.ToLower(strings.TrimSuffix(registryHost, ":443"))
	if len(validation.IsDNS1123Subdomain(host)) != 0 {
		return false
	}

	suffixes := []string{"azurecr.io", "azurecr.cn", "azurecr.de", "azurecr.us"}
	if env != nil {
		suffix := strings.Trim(strings.ToLower(env.ContainerRegistryDNSSuffix), ".")
		if strings.Contains(suffix, ".") && len(validation.IsDNS1123Subdomain(suffix)) == 0 {
			suffixes = append(suffixes, suffix)
		}
	}
	for _, suffix := range suffixes {
		if strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}
