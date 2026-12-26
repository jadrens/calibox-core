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
# Some images leave out /usr/share/doc, so take the example of the archive.
mkdir /tmp/archive
tar -C /tmp/archive --strip-components=1 -xzf /dist/*.tar.gz
calibox-core --check -c /tmp/archive/linux.yaml
test -f /usr/lib/systemd/system/calibox-core.service
test -d /etc/calibox
if command -v dpkg > /dev/null; then dpkg -r calibox-core; else rpm -e calibox-core; fi
test ! -e /usr/bin/calibox-core
