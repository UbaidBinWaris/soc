#!/bin/sh
# Removes what install.sh installed and gives OpenSnitch its old settings back.
#   --purge   also delete the policy, logs and recorded packets
set -eu
data=${XDG_DATA_HOME:-$HOME/.local/share}
conf=${XDG_CONFIG_HOME:-$HOME/.config}

sh "$(dirname "$0")/setup.sh" --undo
rm -rf "$data/gnome-shell/extensions/soc@ubaidbinwaris.github.io"
rm -f "$HOME/.local/bin/soc" "$HOME/.local/bin/socd" "$conf/systemd/user/socd.service"
systemctl --user daemon-reload
if [ "${1:-}" = --purge ]; then
	# Only these two: the signing key of the phone app is kept in the same folder.
	rm -f "$conf/soc/config.json" "$conf/soc/personal.json"
	rmdir --ignore-fail-on-non-empty "$conf/soc" || true
	rm -rf "$data/soc"
	echo "Removed, including your policy, logs and recorded packets."
else
	echo "Removed. Your policy and logs are still in $conf/soc and $data/soc."
fi
