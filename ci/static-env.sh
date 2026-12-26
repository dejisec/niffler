# shellcheck shell=sh
# Sourced by the release builds, the lab's runner and ci/setup-libnfs.sh.
# shellcheck disable=SC2034 # read by the scripts that source this file
HARDEN_CFLAGS="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong"

# Points pkg-config at PREFIX only, so no system or Homebrew libnfs.pc can be picked up
# (PKG_CONFIG_PATH is searched before PKG_CONFIG_LIBDIR, a sysroot moves the system root).
use_static_libnfs() {
    unset PKG_CONFIG_PATH PKG_CONFIG_SYSROOT_DIR SYSROOT PKG_CONFIG \
        TARGET_PKG_CONFIG_PATH TARGET_PKG_CONFIG_LIBDIR TARGET_PKG_CONFIG_SYSROOT_DIR
    PKG_CONFIG_LIBDIR="$1/lib/pkgconfig"
    # Any value selects static linking; the build stamp as the value makes cargo rerun build.rs
    # (pkg-config emits rerun-if-env-changed for it) and relink when the library is rebuilt.
    LIBNFS_STATIC=$(cat "$1/.niffler-stamp" 2>/dev/null || echo 1)
    export PKG_CONFIG_LIBDIR LIBNFS_STATIC
}
