#!/usr/bin/env bash
# Builds the release's static libnfs for a CI job: Ubuntu packages 5.0.2, and Niffler needs 8.0.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
prefix=$PWD/target/libnfs
sh ci/libnfs.sh build "$prefix"
# shellcheck source=/dev/null
. ci/static-env.sh
use_static_libnfs "$prefix"
printf '%s\n' "PKG_CONFIG_LIBDIR=$PKG_CONFIG_LIBDIR" "LIBNFS_STATIC=$LIBNFS_STATIC" >>"${GITHUB_ENV:?}"
