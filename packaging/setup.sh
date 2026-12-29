#!/bin/sh
# Turns Soc on for the current user, or off again. The files must already be
# installed. The Arch package calls this soc-setup.
#   --undo      turn it off and give OpenSnitch its old settings back
#   --no-root   skip the part that needs sudo
set -eu
uuid=soc@ubaidbinwaris.github.io
root=${DESTDIR:-} # only for testing
conf=$root/etc/opensnitchd/default-config.json

# OpenSnitch picks the changes up by itself, so no connection is dropped.
system_on() {
	# A private folder for the socket. In /tmp, any program could create it
	# first and pose as the firewall's owner.
	mkdir -p "$root/etc/tmpfiles.d"
	echo "d /run/soc 0700 $1 $(id -gn "$1") -" >"$root/etc/tmpfiles.d/soc.conf"
	[ -n "$root" ] || systemd-tmpfiles --create /etc/tmpfiles.d/soc.conf

	[ -e "$conf.before-soc" ] || cp -p "$conf" "$conf.before-soc"
	# InterceptUnknown:   also report traffic that matches no known program.
	# FlushConnsOnStart:  when true, every firewall restart cuts all connections.
	new=$(jq '.Server.Address = "unix:///run/soc/osui.sock"
		| .InterceptUnknown = true
		| .Internal.FlushConnsOnStart = false' "$conf")
	[ -n "$new" ]
	printf '%s\n' "$new" >"$conf" # in place: OpenSnitch watches this very file
}

system_off() {
	rm -f "$root"/etc/opensnitchd/rules/[0-9][0-9][0-9]-soc-*.json "$root/etc/tmpfiles.d/soc.conf"
	rm -rf "$root/run/soc"
	if [ -e "$conf.before-soc" ]; then
		cat "$conf.before-soc" >"$conf"
		rm "$conf.before-soc"
	fi
}

case ${1:-} in
--system-on) system_on "$2"; exit ;;
--system-off) system_off; exit ;;
"" | --undo | --no-root) ;;
*) echo "usage: ${0##*/} [--undo | --no-root]" >&2; exit 2 ;;
esac

[ "$(id -u)" -ne 0 ] || { echo "Run this as your normal user. It asks for sudo when needed." >&2; exit 1; }
enabled=$(gsettings get org.gnome.shell enabled-extensions 2>/dev/null) || enabled= # no GNOME, no menu

if [ "${1:-}" = --undo ]; then
	# Rules held only in memory outlive the service, so switch them off first.
	PATH=$PATH:$HOME/.local/bin
	for change in "mode observe" "malware off" "trackers off"; do
		soc $change || echo "Could not run 'soc $change'. Restart opensnitchd afterwards." >&2
	done
	sleep 2
	systemctl --user disable --now --quiet socd || true
	sudo sh "$0" --system-off
	if [ -n "$enabled" ]; then
		gsettings set org.gnome.shell enabled-extensions \
			"$(echo "$enabled" | sed "s/, '$uuid'//; s/'$uuid', //; s/\['$uuid'\]/@as []/")"
	fi
	echo "Soc is off, and OpenSnitch has its old settings back."
	exit
fi

# Files in the home folder win over the ones in /usr, so an old copy there would run instead.
case $0 in
/usr/*)
	if [ -e "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/socd.service" ]; then
		echo "Soc is also installed in your home folder. Remove that copy first, with ./packaging/uninstall.sh from its source folder." >&2
		exit 1
	fi ;;
esac

case $enabled in
"" | *"'$uuid'"*) ;;
"@as []" | "[]") gsettings set org.gnome.shell enabled-extensions "['$uuid']" ;;
*) gsettings set org.gnome.shell enabled-extensions "${enabled%]}, '$uuid']" ;;
esac

if [ "${1:-}" != --no-root ]; then
	echo "Setting up OpenSnitch (needs sudo)"
	sudo sh "$0" --system-on "$(id -un)"
fi

systemctl --user daemon-reload
systemctl --user enable --quiet socd
systemctl --user restart socd
echo "Done. Log out and back in once to see the shield in the top bar. Try: soc status"
