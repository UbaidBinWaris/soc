#!/bin/sh
# The part of the installation that needs root. install.sh runs it.
# OpenSnitch picks the changes up by itself, so no connection is dropped.
set -eu
user=${1:?usage: root-setup.sh USER}
root=${DESTDIR:-} # only for testing
conf=$root/etc/opensnitchd/default-config.json
group=$(id -gn "$user")

# A private folder for the socket. In /tmp, any program could create it first
# and pose as the firewall's owner.
mkdir -p "$root/etc/tmpfiles.d"
echo "d /run/soc 0700 $user $group -" >"$root/etc/tmpfiles.d/soc.conf"
[ -n "$root" ] || systemd-tmpfiles --create /etc/tmpfiles.d/soc.conf

[ -e "$conf.before-soc" ] || cp -p "$conf" "$conf.before-soc"
# InterceptUnknown:   also report traffic that matches no known program.
# FlushConnsOnStart:  when true, every firewall restart cuts all connections.
new=$(jq '.Server.Address = "unix:///run/soc/osui.sock"
	| .InterceptUnknown = true
	| .Internal.FlushConnsOnStart = false' "$conf")
[ -n "$new" ]
printf '%s\n' "$new" >"$conf" # in place: OpenSnitch watches this very file
