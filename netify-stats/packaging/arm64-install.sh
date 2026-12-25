#!/bin/sh
# Generated bundles substitute the series, package names and digests.
set -eu
cd "$(dirname "$0")"
. /etc/openwrt_release
case "$DISTRIB_ID/$DISTRIB_RELEASE" in
    OpenWrt/@SERIES@.*) ;;
    *) echo 'This installer requires OpenWrt @SERIES@.' >&2; exit 1 ;;
esac
case "$DISTRIB_ARCH" in
    aarch64_generic) pkg='@GENERIC@'; digest='@GENERIC_SHA@' ;;
    aarch64_cortex-a53) pkg='@COMPAT@'; digest='@COMPAT_SHA@' ;;
    *) echo 'This firmware has no matching ARM64 package.' >&2; exit 1 ;;
esac
printf '%s  %s\n' "$digest" "$pkg" | sha256sum -c -
case "$pkg" in
    *.ipk) opkg update && opkg install "./$pkg" ;;
    *.apk) apk update && apk add --allow-untrusted "./$pkg" ;;
esac
