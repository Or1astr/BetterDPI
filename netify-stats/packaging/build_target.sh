#!/usr/bin/env bash
# Run in an initialized SDK. Never change ARCH_PACKAGES for the SDK or its dependencies.
set -euo pipefail
arch=$1 series=$2 sdk=$3 ext=$4 output=$5
version=$(sed -n 's/^PKG_VERSION:=//p' package/luci-app-netify-stats/Makefile)
test -n "$version"
grep -Fx "CONFIG_TARGET_ARCH_PACKAGES=\"$arch\"" .config
mkdir -p "$output"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pack() {
    local abi=$1 compat=$2 package dst
    make package/luci-app-netify-stats/compile V=s -j2 BETTERDPI_COMPAT="$compat"
    mapfile -t packages < <(find "bin/packages/$arch" -type f -name "luci-app-netify-stats[-_][0-9]*.$ext")
    test "${#packages[@]}" -eq 1
    package="$output/BetterDPI-$version-openwrt-$sdk-$abi.$ext"
    # APK uses the same output path on the next pass. Move it so make
    # regenerates package metadata using the existing compiled objects.
    mv "${packages[0]}" "$package"
    dst="$work/$abi"
    mkdir "$dst"
    if [ "$ext" = ipk ]; then
        tar -xzOf "$package" ./control.tar.gz | tar -xzOf - ./control | grep -Fx "Architecture: $abi"
        tar -xzOf "$package" ./data.tar.gz | tar -xzC "$dst"
    else
        staging_dir/host/bin/apk adbdump --allow-untrusted "$package" | grep -E "^[[:space:]]*arch: $abi$"
        staging_dir/host/bin/apk extract --allow-untrusted --destination "$dst" "$package"
    fi
    test -x "$dst/usr/sbin/betterdpid"
}

pack "$arch" 0
case "$arch" in
    x86_64)
        cp "$output/BetterDPI-$version-openwrt-$sdk-$arch.$ext" "$output/BetterDPI-openwrt-$series-x86_64.$ext" ;;
    aarch64_generic)
        pack aarch64_cortex-a53 1
        cmp "$work/$arch/usr/sbin/betterdpid" "$work/aarch64_cortex-a53/usr/sbin/betterdpid" ;;
    *) exit 1 ;;
esac
