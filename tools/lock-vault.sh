#!/bin/sh
# Give the vault of a project to root, so that no program of your own user can read it. Linux only.
#
#   sudo tools/lock-vault.sh VAULT_FOLDER          lock. "agent-safe move-out" shows the folder
#   sudo tools/lock-vault.sh --open VAULT_FOLDER   give it back to you, for example for a new value or for --undo
#
# Read this file and tools/vault-run.py before you start them, because they run as root. What they do:
#   1. make a system user "agent-safe-vault" that cannot log in
#   2. copy vault-run.py to /usr/local/lib/agent-safe/, where only root can change it
#   3. move the vault to /var/lib/agent-safe-vault/, where only root can read it
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; umask 077
stop() { echo "STOP: $1" >&2; exit 2; }
open=; [ "${1:-}" = --open ] && { open=1; shift; }
[ "$(uname)" = Linux ] || stop "this works on Linux only."
[ "$(id -u)" = 0 ] || stop "start this with sudo."
me=${SUDO_USER:-}; [ -n "$me" ] && [ "$me" != root ] || stop "start this with sudo from your own user."
from=${1:-}; id=${from##*/}
case $id in *[!0-9a-f]*|'') stop "write the vault folder." ;; esac; [ ${#id} = 16 ] || stop "write the vault folder."
case $from in /*) ;; *) stop "write the full path of the vault folder." ;; esac
as() { runuser -u "$me" -- "$@"; }   # each read and write in the folder of the user has the rights of the user only
store=/var/lib/agent-safe-vault; lib=/usr/local/lib/agent-safe

if [ -n "$open" ]; then
  [ -d "$store/$id" ] || stop "this vault is not locked."
  tar -C "$store/$id" -cf - . | as tar -C "$from" --no-same-owner -xf -
  [ "$(sha256sum < "$store/$id/values.json")" = "$(as cat "$from/values.json" | sha256sum)" ] || stop "the copy is not the same. Nothing was deleted."
  as rm -f "$from/locked"; rm -rf "${store:?}/$id"
  echo "The vault is open. Your user can read it again. Lock it when you are ready."; exit 0
fi

as test -f "$from/values.json" || stop "there is no vault in this folder."
[ ! -e "$store/$id" ] || stop "this vault is locked already."
id agent-safe-vault >/dev/null 2>&1 || useradd --system --home-dir "$store/home" --shell /usr/sbin/nologin agent-safe-vault
install -d -m 711 -o root -g root "$store"; install -d -m 700 -o agent-safe-vault -g "$(id -g agent-safe-vault)" "$store/home"
install -d -m 755 -o root -g root "$lib"; install -m 755 -o root -g root "$(dirname "$0")/vault-run.py" "$lib/vault-run"
install -d -m 700 -o root -g root "$store/$id"
as tar -C "$from" -cf - . | tar -C "$store/$id" --no-same-owner -xf -
[ -f "$store/$id/values.json" ] && [ ! -L "$store/$id/values.json" ] && [ "$(sha256sum < "$store/$id/values.json")" = "$(as cat "$from/values.json" | sha256sum)" ] || { rm -rf "${store:?}/$id"; stop "the copy is not the same. Nothing changed."; }
chown -R root:root "$store/$id"; chmod -R go= "$store/$id"
as find "$from" -mindepth 1 -delete; as touch "$from/locked"
echo "Locked. Only root can read the values now."
echo "Start your program in its folder:  sudo -k $lib/vault-run $id -- COMMAND"
echo "It runs as the user agent-safe-vault. This user must be able to read the project."
if as sudo -k -n true 2>/dev/null; then echo "WARNING: your user can use sudo without a password. So an agent can too, and the lock does not help."; fi
case " $(id -nG "$me") " in *" docker "*|*" podman "*) echo "WARNING: your user is in the group docker. A program of this user can become root with it, and then the lock does not help. Keep the agent in a sandbox." ;; esac
