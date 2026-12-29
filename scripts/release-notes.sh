#!/usr/bin/env bash
# Include the final migration instructions and reporter credit in each component release.
set -euo pipefail

case "$1" in
  controller-1.9.1|webhook-1.9.1|vaultenv-1.9.1)
    awk '/^## Version / { if (found) exit; found = ($0 == "## Version 1.9.1") }
         found { print }
         END { if (!found) exit 1 }' CHANGELOG-1.9.md
    ;;
esac
jq -r '.body' "$2"
