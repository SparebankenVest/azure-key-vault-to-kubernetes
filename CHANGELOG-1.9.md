---
title: "Changelog for Version 1.9"
description: "All changes in version 1.9"
---

# Changelog for Version 1.9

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
