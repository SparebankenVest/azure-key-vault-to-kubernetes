<p align="center"><img src="akv2k8s.png" width="300" /></p>
<h1 align="center">Azure Key Vault to Kubernetes</h1>

> [!WARNING]
> **akv2k8s is deprecated. This is the final release from the current maintainers.**
>
> We will not publish further security updates, bug fixes, or new features. We are moving our own workloads to other solutions and recommend that you [plan your migration](#overview) too.
>
> **Upgrading an existing installation?** Read the [1.9.1 upgrade steps](CHANGELOG-1.9.md#required-upgrade-steps) before upgrading. Configure trusted registries first, then recreate injected Pods after the upgrade.
>
> If you want to continue developing or maintaining akv2k8s, [fork this repository](https://github.com/SparebankenVest/azure-key-vault-to-kubernetes/fork) or copy it under the [Apache License 2.0](LICENSE). You will be responsible for security fixes and releases of your version.

<p align="center">

  <a href="https://github.com/SparebankenVest/azure-key-vault-to-kubernetes/actions">
    <img src="https://img.shields.io/github/actions/workflow/status/sparebankenvest/azure-key-vault-to-kubernetes/controller-build.yaml?style=flat&label=Controller&branch=master" alt="Controller Build Status">
    <img src="https://img.shields.io/github/actions/workflow/status/sparebankenvest/azure-key-vault-to-kubernetes/webhook-build.yaml?style=flat&label=WebHook&branch=master" alt="WebHook Build Status">
    <img src="https://img.shields.io/github/actions/workflow/status/sparebankenvest/azure-key-vault-to-kubernetes/vaultenv-build.yaml?style=flat&label=VaultEnv&branch=master" alt="VaultEnv Build Status">
  </a>

  <a href="https://goreportcard.com/report/github.com/SparebankenVest/azure-key-vault-to-kubernetes">
    <img src="https://goreportcard.com/badge/github.com/SparebankenVest/azure-key-vault-to-kubernetes?style=flat" alt="Go Report Card">
  </a>

  <a href="https://github.com/SparebankenVest/azure-key-vault-to-kubernetes/releases/latest">
    <img src="https://img.shields.io/github/v/release/sparebankenvest/azure-key-vault-to-kubernetes?sort=semver&style=flat&label=latest%20release" alt="Release">
  </a>

  <a href="https://github.com/SparebankenVest/azure-key-vault-to-kubernetes/releases/latest">
    <img src="https://img.shields.io/github/v/tag/sparebankenvest/azure-key-vault-to-kubernetes?style=flat&label=latest%20tag" alt="Tag">
  </a>

  <a href="https://hub.docker.com/r/spvest/azure-keyvault-controller">
    <img src="https://img.shields.io/docker/pulls/spvest/azure-keyvault-controller?label=controller%20downloads&style=flat" alt="Docker Pulls">
  </a>

  <a href="https://hub.docker.com/r/spvest/azure-keyvault-webhook">
    <img src="https://img.shields.io/docker/pulls/spvest/azure-keyvault-webhook?label=env-injector%20downloads&style=flat" alt="Docker Pulls">
  </a>

</p>

<p align="center"><i>Azure Key Vault to Kubernetes (akv2k8s) makes Azure Key Vault secrets, certificates and keys available to applications in Kubernetes.</i></p>

<p align="center"><i>Documentation available at <a href="https://akv2k8s.io">https://akv2k8s.io</a>. Join our <a href="https://join.slack.com/t/akv2k8s/shared_invite/zt-lfx2qdky-SGjwN8qTfca6bdeIyk46lg">Slack Workspace</a> to ask questions to the akv2k8s community.</i></p>

## Overview

For existing deployments, consider [External Secrets Operator](https://external-secrets.io) to synchronize Kubernetes Secrets or the [Secrets Store CSI Driver](https://secrets-store-csi-driver.sigs.k8s.io/) to mount secrets as files. If you manage encrypted secrets in Git, consider [Sealed Secrets](https://github.com/bitnami/sealed-secrets) or [SOPS](https://getsops.io/).

akv2k8s makes Azure Key Vault objects available to Kubernetes in two ways:

* As native Kubernetes `Secret`s
* As environment variables directly injected into your Container application

The **Azure Key Vault Controller** (Controller for short) is responsible for synchronizing Secrets, Certificates and Keys from Azure Key Vault to native `Secret`s in Kubernetes.

The **Azure Key Vault Env Injector** (Env Injector for short) is responsible for transparently injecting Azure Key Vault secrets as environment variables into Container applications, without touching disk or exposing the actual secret to Kubernetes.

## Goals

The goals for this project were:

1. Avoid a direct program dependency on Azure Key Vault for getting secrets, and adhere to the 12 Factor App principle for configuration (https://12factor.net/config)
2. Make it simple, secure and low risk to transfer Azure Key Vault secrets into Kubernetes as native Kubernetes secrets
3. Securely and transparently be able to inject Azure Key Vault secrets as environment variables to applications, without having to use native Kubernetes secrets

## Installation

For installation instructions, see documentation at https://akv2k8s.io/installation/.

## Credits

Credit goes to Banzai Cloud for coming up with the original idea of environment injection for their [bank-vaults](https://bank-vaults.dev) solution, which they use to inject Hashicorp Vault secrets into Pods.

## Continuing development

Future development must take place in an independent fork or copy. If you publish a fork, tell users where to find your releases and how to report security issues to your maintainers.

**[Code of Conduct](CODE_OF_CONDUCT.md)**

Sparebanken Vest has adopted a Code of Conduct that we expect project participants to adhere to. Please read the full text so that you can understand what actions will and will not be tolerated.

**[License](LICENSE)**

Azure Key Vault to Kubernetes is licensed under Apache License 2.0.

### Documentation source

The documentation is located in a separate repository at https://github.com/SparebankenVest/akv2k8s-website. We're using Gatsby + MDX (Markdown + JSX) to generate static docs for https://akv2k8s.io.

## Image Attestations

Container builds in this repository emit BuildKit provenance and SBOM attestations.

You can verify the GitHub artifact attestation for a released webhook image with:

```sh
gh attestation verify \
  "oci://docker.io/spvest/azure-keyvault-webhook:1.8.4-beta5" \
  --repo "SparebankenVest/azure-key-vault-to-kubernetes" \
  --signer-workflow "SparebankenVest/azure-key-vault-to-kubernetes/.github/workflows/webhook-release.yaml" \
  --source-ref "refs/tags/webhook-1.8.4-beta5"
```

Add `--format json` if you want to inspect the verified statement, subject digest, and
workflow identity in detail.

Release workflows also publish GitHub Releases for component tags. Those release pages
include generated release notes since the previous stable release for that component,
and attach plain SPDX SBOM assets for each published platform image.

You can also download the GitHub attestation bundle for offline verification with:

```sh
gh attestation download \
  "oci://docker.io/spvest/azure-keyvault-webhook:1.8.4-beta5" \
  --repo "SparebankenVest/azure-key-vault-to-kubernetes"
```
