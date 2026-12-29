#!/bin/sh
# Installs Soc for the current user. Run it again after changing the code.
#   --no-root   skip the part that needs sudo
set -eu
cd "$(dirname "$0")/.."
uuid=soc@ubaidbinwaris.github.io
data=${XDG_DATA_HOME:-$HOME/.local/share}
conf=${XDG_CONFIG_HOME:-$HOME/.config}

[ "$(id -u)" -ne 0 ] || { echo "Run this as your normal user. It asks for sudo when needed." >&2; exit 1; }
for tool in go opensnitchd jq gsettings; do
	command -v "$tool" >/dev/null || { echo "$tool is missing. On Arch: sudo pacman -S go opensnitch jq glib2" >&2; exit 1; }
done
command -v dumpcap >/dev/null || echo "Note: without dumpcap (wireshark-cli) packets are not recorded."

echo "Building"
go build -trimpath -o bin/ ./cmd/soc ./cmd/socd

echo "Installing the programs, service and GNOME extension"
install -Dm755 -t "$HOME/.local/bin" bin/soc bin/socd
install -Dm644 -t "$conf/systemd/user" packaging/socd.service
install -Dm644 -t "$data/gnome-shell/extensions/$uuid" extension/*

enabled=$(gsettings get org.gnome.shell enabled-extensions)
case $enabled in
*"'$uuid'"*) ;;
"@as []" | "[]") gsettings set org.gnome.shell enabled-extensions "['$uuid']" ;;
*) gsettings set org.gnome.shell enabled-extensions "${enabled%]}, '$uuid']" ;;
esac

if [ "${1:-}" != --no-root ]; then
	echo "Setting up OpenSnitch (needs sudo)"
	sudo sh packaging/root-setup.sh "$(id -un)"
fi

systemctl --user daemon-reload
systemctl --user enable --quiet socd
systemctl --user restart socd
echo "Done. Log out and back in once to see the shield in the top bar. Try: soc status"
