#!/bin/sh
# Installs, runs and removes the package from /dist. Runs as root in a container.
set -ex
if command -v dpkg > /dev/null; then
  dpkg -i /dist/*.deb
elif command -v dnf > /dev/null; then
  dnf install -qy /dist/*.rpm
else
  rpm -i /dist/*.rpm
fi
calibox-core -V
# Some images leave out /usr/share/doc. They have tar for the example of the archive.
example=/usr/share/doc/calibox-core/examples/linux.yaml
if [ ! -f "$example" ]; then
  mkdir /tmp/archive
  tar -C /tmp/archive --strip-components=1 -xzf /dist/*.tar.gz
  example=/tmp/archive/linux.yaml
fi
calibox-core --check -c "$example"
printf 'version: 1\ninbounds:\n- {name: in, type: socks5, listen: 127.0.0.1:1080}\noutbounds:\n- {name: t, type: tsubasa, server: 127.0.0.1, port: 1}\nroute:\n- MATCH,t\n' > /tmp/tsubasa.yaml
calibox-core --check -c /tmp/tsubasa.yaml > /tmp/tsubasa.log 2>&1 || true
cat /tmp/tsubasa.log
if grep -q 'unknown outbound type' /tmp/tsubasa.log; then exit 1; fi
test -f /usr/lib/systemd/system/calibox-core.service
test -d /etc/calibox
if command -v dpkg > /dev/null; then dpkg -r calibox-core; else rpm -e calibox-core; fi
test ! -e /usr/bin/calibox-core
