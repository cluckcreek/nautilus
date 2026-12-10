#!/bin/sh
# Starts a session bus, an unlocked keyring and a virtual display, then runs the command.
set -eu
export HOME="${HOME:-/tmp/home}"
mkdir -p "$HOME"
if ! getent passwd "$(id -u)" >/dev/null; then
  echo "e2e:x:$(id -u):$(id -g)::$HOME:/bin/sh" >>/etc/passwd
fi
exec dbus-run-session -- sh -c '
  printf test | gnome-keyring-daemon --unlock --components=secrets >/dev/null
  exec xvfb-run -a -s "-screen 0 1280x900x24" "$@"
' sh "$@"
