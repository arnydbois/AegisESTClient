#!/usr/bin/env bash
#================================================================================================================
# Name        : run.sh
# Version     : 0.1.0-dev
# Author      : GASTIGER Arnaud
# Function    : Tests the package with the real gateway and a real system.
# Description : - Starts the test server of AegisEST, with a simulated authority, then tests/Package/cycle.sh.
#               - With an image, the system is a container with systemd. Without one, it is this machine, which is changed: use a disposable one.
# Usage       : tests/Package/run.sh <package> <AegisEST.TestServer.dll> [image]
#================================================================================================================

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
container=
cleanup() {
  exec 3>&- || true
  [ -z "$container" ] || docker rm --force "$container" >/dev/null
  rm -rf "$work" 2>/dev/null || sudo rm -rf "$work"
}
trap cleanup EXIT

# The server stops when its input closes.
mkfifo "$work/input"
dotnet "$2" "$work/gateway" < "$work/input" > "$work/output" 2> "$work/gateway.log" &
exec 3> "$work/input"
wait_for() { for _ in $(seq 60); do grep -q "$1" "$work/output" && return; sleep 0.5; done; cat "$work/gateway.log"; exit 1; }
wait_for '"url"'
field() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" "$work/output" | head -1; }

mkdir "$work/share"
cp "$1" "$work/share/aegisest-client.deb"
cp "$here/cycle.sh" "$work/share/"
cp "$(field root)" "$work/share/authorities.pem"
echo "enroll $(field device) $(field profile)" >&3
wait_for '^Code:'
sed -n 's/^Code: *//p' "$work/output" | head -1 > "$work/share/code"
cat > "$work/share/config.json" <<END
{
  "gateway": { "url": "$(field url)", "trusted_authorities": "authorities.pem" },
  "services": {
    "syslog": {
      "label": "$(field label)",
      "device": "$(field device)",
      "subject": "CN=$(field name)",
      "dns_names": ["$(field name)"],
      "rsyslog": {}
    }
  }
}
END

if [ $# -lt 3 ]; then
  sudo bash "$work/share/cycle.sh"
  exit
fi

# The images forbid the start of any service (policy-rc.d), unlike a server.
container=$(docker run --detach --privileged --network host --cgroupns host --tmpfs /run --tmpfs /tmp \
  --env http_proxy --env https_proxy --volume /sys/fs/cgroup:/sys/fs/cgroup:rw --volume "$work/share:/share:ro" "$3" \
  sh -c 'apt-get update -qq && apt-get install -qq systemd-sysv >/dev/null 2>&1
    rm -f /usr/sbin/policy-rc.d && exec /sbin/init')
for _ in $(seq 90); do
  docker exec "$container" test -S /run/systemd/private 2>/dev/null && break
  sleep 1
done
docker exec --env http_proxy --env https_proxy "$container" bash /share/cycle.sh || { docker logs "$container" | tail -20; exit 1; }
