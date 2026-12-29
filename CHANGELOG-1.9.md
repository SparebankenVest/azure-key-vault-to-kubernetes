---
title: "Changelog for Version 1.9"
description: "All changes in version 1.9"
---

# Changelog for Version 1.9

## Version 1.9.1

**Final security release.** akv2k8s is deprecated. The current maintainers will not publish further security updates, bug fixes, or features. Plan to migrate to a maintained alternative. To continue development, fork or copy the project under the Apache License 2.0.

### Security changes

* The legacy HTTP validation endpoint is now a compatibility response only. It no longer reads or writes Kubernetes Secrets, issues certificates, or returns credentials. New clients use verified mutual TLS directly.
* Newly injected Pods receive individual client certificate Secrets bound to the Pod UID. Kubernetes collects these Secrets when the Pods are deleted. The controller renews eligible certificates within 30 days of expiry while the issuing CA remains valid.
* The controller checks ownership before changing existing Secrets and ConfigMaps. Shared Opaque Secrets and ConfigMaps require separate, explicit data keys. The controller rejects ServiceAccount token outputs and the reserved namespace root CA ConfigMap.
* The injector restricts authenticated registry inspection to configured hosts. The release also validates Azure Key Vault endpoints, reduces sensitive logging, and updates dependencies.

### Required upgrade steps

1. **Before upgrading**, set `env_injector.dockerImageInspection.trustedRegistries` to the exact registry hosts that require authenticated image inspection. The default is an empty list. Unlisted registries use anonymous HTTPS. Containers with an explicit command skip inspection.
2. Check existing output ownership, distinct shared keys, duplicate or reserved `ENV_INJECTOR_*` variables, and Azure cloud settings. The supported Key Vault DNS suffixes are `vault.azure.net`, `vault.usgovcloudapi.net`, `vault.azure.cn` and `vault.microsoftazure.de`.
3. Upgrade the controller, webhook and environment injector together to `1.9.1` using Helm chart `2.9.1`. Review any image overrides. If managing RBAC separately, grant the controller `get` on Pods for renewal; the webhook only needs `create` and `get` on Secrets.
4. Keep `env_injector.certificate.caGeneration` unchanged. Online Helm upgrades reuse the release's generated CA. Offline rendering cannot look it up. Verify the CA before and after the upgrade. Deliberate CA replacement requires recreating injected Pods.
5. **Roll out all injected workloads** after the webhook is ready. An application container restart alone does not replace the injected binary or migrate legacy certificates. Verify new Pods are ready and can retrieve their expected values before retiring old credentials.

### Remaining trust boundary

Centralized authentication still uses a shared Azure identity. Pod authentication does not enforce per-workload access to individual Key Vault objects. Limit the identity's permissions and restrict who may deploy workloads and manage AzureKeyVaultSecret resources in enabled namespaces. Legacy certificate compatibility remains during migration.

### Acknowledgments

Thank you to **Erlend Røsvik, Intelliapp AS** for responsibly reporting security issues in akv2k8s and coordinating disclosure with the maintainers.

## Version 1.9.0

### Deprecation

akv2k8s is being deprecated and will no longer receive new features. See the [README](README.md#overview) for recommended migration alternatives.

### Env-Injector

* The injected VaultEnv init container has a default CPU request of `5m`, a memory request of `32Mi`, and a memory limit of `32Mi` ([#852](https://github.com/SparebankenVest/azure-key-vault-to-kubernetes/pull/852), [#853](https://github.com/SparebankenVest/azure-key-vault-to-kubernetes/pull/853)). Override them with `WEBHOOK_INIT_CONTAINER_REQUESTS_CPU`, `WEBHOOK_INIT_CONTAINER_REQUESTS_MEMORY`, and `WEBHOOK_INIT_CONTAINER_LIMITS_MEMORY` on the webhook.
* The webhook now parses image references before looking up registry credentials. For Azure Container Registry (ACR), it validates the registry hostname and exchanges an Azure Resource Manager access token for a registry token instead of passing service principal credentials directly to the registry.
* ACR token exchanges and authenticated requests are restricted to the registry's HTTPS origin. For other registries, the webhook continues to support Kubernetes image pull secrets, Docker credentials, and Google and Amazon registry helpers.
* Generated mTLS client certificates now use 3072-bit RSA keys.

### Build and dependencies

* Upgrade to Go 1.27, Kubernetes Go libraries v0.37.0, and controller-runtime v0.25.0.
* Update the Azure SDK, Prometheus client, and container registry libraries.

### Image versions

| Type         | Component                        | Version |
| ------------ | -------------------------------- | ------- |
| Docker Image | spvest/azure-keyvault-controller | 1.9.0   |
| Docker Image | spvest/azure-keyvault-webhook    | 1.9.0   |
| Docker Image | spvest/azure-keyvault-env        | 1.9.0   |

### Acknowledgments

Thanks to ozgun kultekin, [wakefield co](https://wakefield.co) for reporting the issues concerning identification of Azure Container Registry hosts and ACR credential handling.
