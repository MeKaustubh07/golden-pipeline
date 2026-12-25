#!/usr/bin/env bash
# Installs the named tools into .tools/, each at a fixed version, and refuses any
# download whose SHA-256 is not the one written here. A scanner is code that runs with
# access to the repository: "the latest version" is not good enough.
#
#   scripts/install_tools.sh conftest gitleaks trivy terraform actionlint
set -euo pipefail
dir="${TOOLS_DIR:-$(cd "$(dirname "$0")/.." && pwd)/.tools}"
mkdir -p "$dir"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) os=linux ;;
  Darwin-arm64) os=mac ;;
  *) echo "unsupported machine: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
gh=https://github.com

for tool in "$@"; do
  case "$tool-$os" in
    conftest-linux)   url=$gh/open-policy-agent/conftest/releases/download/v0.71.1/conftest_0.71.1_Linux_x86_64.tar.gz
                      sum=c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985 ;;
    conftest-mac)     url=$gh/open-policy-agent/conftest/releases/download/v0.71.1/conftest_0.71.1_Darwin_arm64.tar.gz
                      sum=e1cc50d2590b6c5e3da6912666a71264bae82d60bdd62d7ae2b99971ccc8eedd ;;
    gitleaks-linux)   url=$gh/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
                      sum=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
    gitleaks-mac)     url=$gh/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz
                      sum=b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 ;;
    trivy-linux)      url=$gh/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz
                      sum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;;
    trivy-mac)        url=$gh/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-ARM64.tar.gz
                      sum=83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5 ;;
    actionlint-linux) url=$gh/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz
                      sum=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 ;;
    actionlint-mac)   url=$gh/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_arm64.tar.gz
                      sum=aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f ;;
    terraform-linux)  url=https://releases.hashicorp.com/terraform/1.17.3/terraform_1.17.3_linux_amd64.zip
                      sum=c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510 ;;
    terraform-mac)    url=https://releases.hashicorp.com/terraform/1.17.3/terraform_1.17.3_darwin_arm64.zip
                      sum=1ec818694f4905a016f34daf131ea6e8a058d1c8fb031eca3b63a19d1f22d184 ;;
    *) echo "unknown tool: $tool" >&2; exit 1 ;;
  esac
  file="$dir/download-$tool"
  curl --proto '=https' -sSfL --retry 3 -o "$file" "$url"
  found=$( (sha256sum "$file" 2>/dev/null || shasum -a 256 "$file") | cut -d' ' -f1)
  if [ "$found" != "$sum" ]; then
    rm -f "$file"
    echo "REFUSED $tool: expected SHA-256 $sum, got $found" >&2
    exit 1
  fi
  case "$url" in
    *.zip) unzip -oq "$file" "$tool" -d "$dir" ;;
    *) tar -xzf "$file" -C "$dir" "$tool" ;;
  esac
  rm -f "$file"
  echo "installed $tool (checksum verified)"
done
