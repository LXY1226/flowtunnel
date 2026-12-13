#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=${1:?expected a version tag or dev commit}
case "$version" in
    *[!A-Za-z0-9.-]*) echo "Invalid package version" >&2; exit 2 ;;
esac
name="flowtunnel-$version-linux-x86_64"
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$name/LICENSES" "$stage/$name/scripts"
install -m 755 bin/linux/flowtunnel "$stage/$name/"
install -m 644 client.linux.example.toml README.md "$stage/$name/"
install -m 755 scripts/openwrt-firewall.sh "$stage/$name/scripts/"
install -m 644 third_party/asio-asio-1-36-0/asio/LICENSE_1_0.txt "$stage/$name/LICENSES/Asio.txt"
install -m 644 third_party/asio-asio-1-36-0/asio/COPYING "$stage/$name/LICENSES/Asio-COPYING.txt"
install -m 644 third_party/tomlplusplus-3.4.0/LICENSE "$stage/$name/LICENSES/tomlplusplus.txt"
tar --owner=0 --group=0 -czf "dist/$name.tar.gz" -C "$stage" "$name"
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
