#!/usr/bin/env bash
# Installs the app on the phone connected by USB and lets it see what other apps do.
#
#   ./install.sh            the only connected phone
#   ./install.sh SERIAL     one of several, as listed by "adb devices"
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
app=io.github.ubaidbinwaris.soc
adb=${SOC_ANDROID_SDK:-$HOME/Android/Sdk}/platform-tools/adb
[[ -x $adb ]] || adb=adb

fail() { echo "install.sh: $*" >&2; exit 1; }

if [[ $# -gt 0 ]]; then
    phone=$1
else
    mapfile -t phones < <("$adb" devices | awk 'NR > 1 && $2 == "device" { print $1 }')
    case ${#phones[@]} in
        1) phone=${phones[0]} ;;
        0) fail "no phone found. Turn on USB debugging, connect the phone and accept the question on its screen." ;;
        *) fail "several devices found: ${phones[*]}. Name one: ./install.sh SERIAL" ;;
    esac
fi

# adb reads standard input unless told not to.
on_phone() { "$adb" -s "$phone" shell "$@" </dev/null; }

abi=$(on_phone getprop ro.product.cpu.abi | tr -d '\r')
apk=$here/build/apk/soc-$abi.apk
[[ -f $apk ]] || fail "$apk is missing. Run ./build.sh first."

"$adb" -s "$phone" install -r "$apk"
# The same three as LoadRepository.PERMISSIONS.
for permission in DUMP PACKAGE_USAGE_STATS INTERACT_ACROSS_USERS; do
    on_phone pm grant "$app" "android.permission.$permission"
done
granted=$(on_phone dumpsys package "$app" | grep -cE 'permission\.(DUMP|PACKAGE_USAGE_STATS|INTERACT_ACROSS_USERS): granted=true' || true)
[[ $granted -ge 3 ]] || fail "the app is installed, but the phone refused the permissions for App activity"
on_phone monkey -p "$app" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
echo "Installed on $phone. Soc is open on the phone."
