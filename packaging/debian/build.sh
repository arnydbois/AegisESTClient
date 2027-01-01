#!/usr/bin/env bash
#================================================================================================================
# Name        : build.sh
# Version     : 0.1.0-dev
# Author      : GASTIGER Arnaud
# Function    : Builds the Debian package.
# Description : - Contains the .NET runtime, which Debian does not provide.
#               - Needs the .NET 10 SDK and dpkg-deb. Runs without root.
# Usage       : packaging/debian/build.sh <output folder>
#================================================================================================================

set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
output=$(mkdir -p "$1" && cd "$1" && pwd)
here=$root/packaging/debian

# In Debian, a tilde comes before the final version: 0.1.0~dev is older than 0.1.0.
version=$(sed -n 's/.*<Version>\(.*\)<\/Version>.*/\1/p' "$root/Directory.Build.props" | tr - '~')
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
chmod 755 "$tree"

dotnet publish "$root/src/AegisESTClient.Cli" --configuration Release --runtime linux-x64 --self-contained \
  --output "$tree/usr/lib/aegisest-client" -p:DebugType=none -p:GenerateDocumentationFile=false
find "$tree/usr/lib/aegisest-client" -type f -exec chmod 644 {} +
chmod 755 "$tree/usr/lib/aegisest-client/aegisest-client"
install -d "$tree/usr/bin" "$tree/etc/aegisest-client"
ln -s ../lib/aegisest-client/aegisest-client "$tree/usr/bin/aegisest-client"

install -Dm644 -t "$tree/usr/lib/systemd/system" "$here/aegisest-client.service" "$here/aegisest-client.timer"
install -Dm644 "$here/apparmor-rsyslog" "$tree/etc/apparmor.d/rsyslog.d/aegisest-client"
install -Dm644 "$root/samples/config.json" "$tree/usr/share/doc/aegisest-client/examples/config.json"
install -Dm644 "$root/LICENSE" "$tree/usr/share/doc/aegisest-client/copyright"
install -Dm644 -t "$tree/usr/share/doc/aegisest-client" "$root/THIRD-PARTY-NOTICES.md" "$root/docs/usage.md"

install -d "$tree/DEBIAN"
install -m755 -t "$tree/DEBIAN" "$here/postinst" "$here/prerm" "$here/postrm"
echo /etc/apparmor.d/rsyslog.d/aegisest-client > "$tree/DEBIAN/conffiles"
size=$(du -sk --exclude=DEBIAN "$tree" | cut -f1)
sed -e '/^#/d' -e "s/@VERSION@/$version/" -e "s/@SIZE@/$size/" "$here/control" > "$tree/DEBIAN/control"

dpkg-deb --root-owner-group --build "$tree" "$output/aegisest-client_${version}_amd64.deb"
