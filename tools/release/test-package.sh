#!/bin/sh
# Installs, runs and removes both editions of the package from /dist. Runs as root in a container.
set -ex
printf 'version: 1\ninbounds:\n- {name: in, type: socks5, listen: 127.0.0.1:1080}\noutbounds:\n- {name: t, type: tsubasa, server: 127.0.0.1, port: 1}\nroute:\n- MATCH,t\n' > /tmp/tsubasa.yaml
for edition in standard noncommercial; do
  if [ "$edition" = standard ]; then arch='*[46]' tsubasa=no; else arch='*-noncommercial' tsubasa=yes; fi
  if command -v dpkg > /dev/null; then
    dpkg -i /dist/$arch.deb
  elif command -v dnf > /dev/null; then
    dnf install -qy /dist/$arch.rpm
  else
    rpm -i /dist/$arch.rpm
  fi
  calibox-core -V
  # Some images leave out /usr/share/doc. They have tar for the files of the archive.
  rm -rf /tmp/archive
  mkdir /tmp/archive
  if tar --version > /dev/null 2>&1; then
    tar -C /tmp/archive --strip-components=1 -xzf /dist/$arch.tar.gz
    if [ -f /tmp/archive/LICENSE-tsubasa ]; then found=yes; else found=no; fi
    [ "$found" = "$tsubasa" ]
    /tmp/archive/calibox-panel -V
  fi
  example=/usr/share/doc/calibox-core/examples/linux.yaml
  [ -f "$example" ] || example=/tmp/archive/linux.yaml
  calibox-core --check -c "$example"
  calibox-core --check -c /tmp/tsubasa.yaml > /tmp/tsubasa.log 2>&1 || true
  cat /tmp/tsubasa.log
  if grep -q 'unknown outbound type' /tmp/tsubasa.log; then found=no; else found=yes; fi
  [ "$found" = "$tsubasa" ]
  test -f /usr/lib/systemd/system/calibox-core.service
  test -d /etc/calibox
  # The first configuration of the panel must suit the core.
  test -f /usr/lib/systemd/system/calibox-panel.service
  calibox-panel setup > /dev/null
  calibox-core --check -c /etc/calibox/config.yaml
  rm /etc/calibox/config.yaml /etc/calibox/panel.yaml
  if command -v dpkg > /dev/null; then dpkg -r calibox-core; else rpm -e calibox-core; fi
  test ! -e /usr/bin/calibox-core
  test ! -e /usr/bin/calibox-panel
done
