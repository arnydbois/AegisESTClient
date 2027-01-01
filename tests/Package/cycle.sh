#!/usr/bin/env bash
#================================================================================================================
# Name        : cycle.sh
# Version     : 0.1.0-dev
# Author      : GASTIGER Arnaud
# Function    : Installs the package, and follows a certificate in rsyslog.
# Description : Runs as root on a disposable system. tests/Package/run.sh prepares its folder and starts it.
# Usage       : tests/Package/run.sh
#================================================================================================================

set -euo pipefail
cd "$(dirname "$0")"
export DEBIAN_FRONTEND=noninteractive
step() { echo "== $*"; }
fail() {
  echo "FAILED: $*"
  journalctl --no-pager -n 40 -u aegisest-client -u rsyslog || true
  exit 1
}

# What rsyslog presents, and what the client believes, as SHA-256 thumbprints.
presented() {
  openssl s_client -connect 127.0.0.1:6514 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 \
    | sed 's/.*=//; s/://g'
}
stored() { sed -n 's/.*"certificate_thumbprint": *"\([0-9A-F]*\)".*/\1/p' /var/lib/aegisest-client/status/syslog.json; }
check() {
  [ "$(presented)" = "$(stored)" ] || fail "rsyslog presents $(presented), and the client has $(stored)."
  grep -q '"service_status": *"ok"' /var/lib/aegisest-client/status/syslog.json || fail "the service is not ok."
}
listen() {
  cat > /etc/rsyslog.d/50-listener.conf <<END
module(load="imtcp" streamDriver.name="$1" streamDriver.mode="1" streamDriver.authMode="anon")
input(type="imtcp" port="6514")
END
  systemctl restart rsyslog
}

step "Installation"
apt-get update -qq
apt-get install -qq apparmor openssl rsyslog rsyslog-gnutls rsyslog-openssl ./aegisest-client.deb > /tmp/apt.log 2>&1 \
  || { cat /tmp/apt.log; exit 1; }
rsyslogd -v | head -1
systemctl is-active aegisest-client.timer
systemd-analyze verify /usr/lib/systemd/system/aegisest-client.{service,timer}
install -m644 config.json authorities.pem /etc/aegisest-client/
listen ossl

step "Enrollment"
aegisest-client enroll syslog < code || fail "enrollment"
first=$(presented)
aegisest-client check || fail "check"

step "Pass started by systemd"
systemctl start aegisest-client.service || fail "pass"
check

step "Same package again, as in an upgrade"
apt-get install -qq --reinstall ./aegisest-client.deb > /tmp/apt.log 2>&1 || { cat /tmp/apt.log; exit 1; }
systemctl is-active --quiet aegisest-client.timer || fail "the timer does not run any more."
check

step "Renewal from the restricted unit"
# The same restrictions as the real pass, with a renewal that does not wait for its date.
mkdir -p /run/systemd/system/aegisest-client.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/aegisest-client renew syslog --force\n' \
  > /run/systemd/system/aegisest-client.service.d/test.conf
systemctl daemon-reload
systemctl start aegisest-client.service || fail "renewal"
rm -r /run/systemd/system/aegisest-client.service.d
systemctl daemon-reload
check
[ "$(presented)" != "$first" ] || fail "the certificate did not change."

step "Return to the previous certificate"
aegisest-client rollback syslog || fail "rollback"
[ "$(presented)" = "$first" ] || fail "the previous certificate is not back."
aegisest-client renew syslog --force || fail "return to the new certificate"
check

# This driver reads the key at each connection, with the account of rsyslog. On Ubuntu, this account is not root.
if grep -q '^$PrivDropToUser' /etc/rsyslog.conf; then
  step "GnuTLS driver: not possible here, rsyslog does not keep the rights of root"
else
  step "GnuTLS driver"
  listen gtls
  aegisest-client renew syslog --force || fail "renewal with GnuTLS"
  check
fi

step "AppArmor"
cat "/proc/$(pidof rsyslogd)/attr/current" 2>/dev/null || echo "no profile"
ls /etc/apparmor.d/rsyslog.d /etc/apparmor.d/*rsyslog* || true
if journalctl -k --no-pager | grep 'DENIED.*aegisest'; then fail "AppArmor refused a file."; fi

step "Removal"
apt-get purge -qq aegisest-client 2>&1 | tail -3
[ -d /var/lib/aegisest-client/services ] || fail "the keys in use were deleted."
[ ! -e /usr/bin/aegisest-client ] || fail "the program remains."
echo "The package works."
