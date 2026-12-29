#!/bin/sh
# Removes Soc and gives OpenSnitch its old settings back.
#   --purge   also delete the policy, logs and recorded packets
set -eu
uuid=soc@ubaidbinwaris.github.io
data=${XDG_DATA_HOME:-$HOME/.local/share}
conf=${XDG_CONFIG_HOME:-$HOME/.config}
[ "$(id -u)" -ne 0 ] || { echo "Run this as your normal user. It asks for sudo when needed." >&2; exit 1; }

# Rules held only in memory outlive the service, so switch them off first.
for change in "mode observe" "malware off" "trackers off"; do
	"$HOME/.local/bin/soc" $change || echo "Could not run 'soc $change'. Restart opensnitchd afterwards." >&2
done
sleep 2
systemctl --user disable --now --quiet socd || true
sudo sh -c '
	rm -f /etc/opensnitchd/rules/[0-9][0-9][0-9]-soc-*.json /etc/tmpfiles.d/soc.conf
	rm -rf /run/soc
	c=/etc/opensnitchd/default-config.json
	if [ -e $c.before-soc ]; then cat $c.before-soc >$c && rm $c.before-soc; fi'

enabled=$(gsettings get org.gnome.shell enabled-extensions | sed "s/, '$uuid'//; s/'$uuid', //; s/\['$uuid'\]/@as []/")
gsettings set org.gnome.shell enabled-extensions "$enabled"
rm -rf "$data/gnome-shell/extensions/$uuid"
rm -f "$HOME/.local/bin/soc" "$HOME/.local/bin/socd" "$conf/systemd/user/socd.service"
systemctl --user daemon-reload
if [ "${1:-}" = --purge ]; then
	rm -rf "$conf/soc" "$data/soc"
	echo "Removed, including your policy, logs and recorded packets."
else
	echo "Removed. Your policy and logs are still in $conf/soc and $data/soc."
fi
