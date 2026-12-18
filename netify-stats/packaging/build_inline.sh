#!/bin/sh
# Build the optional native OpenWrt add-on separately from the LuCI all package.
set -eu
cd "$(dirname "$0")/.."
compiler=${CC:-cc}
case "$("$compiler" -dumpmachine)" in
    x86_64*linux*musl*) ;;
    *) echo 'Use an x86_64 OpenWrt musl toolchain with libnetfilter_queue.' >&2; exit 1 ;;
esac
dest=${1:?Specify an output directory for the optional R14 files}
mkdir -p "$dest/usr/lib/netify-stats" "$dest/usr/sbin" "$dest/etc/init.d"
"$compiler" ${CPPFLAGS:-} ${CFLAGS:--O2} -std=c11 -fPIC -fno-strict-aliasing \
    -Wall -Wextra -Werror -shared egress_budget.c egress_queue.c \
    ${LDFLAGS:-} -Wl,-z,defs,-z,now,-z,relro -lnetfilter_queue \
    -o "$dest/usr/lib/netify-stats/inline.so"
install -m 0755 inline_forward.py "$dest/usr/sbin/betterdpi-inline"
install -m 0755 betterdpi-inline.init "$dest/etc/init.d/betterdpi-inline"
