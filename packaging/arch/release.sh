#!/bin/sh
# Makes the two release files in build/: the source, and the Arch build files for it.
# The version comes from PKGBUILD.
set -eu
cd "$(dirname "$0")/../.."
version=$(. packaging/arch/PKGBUILD && echo "$pkgver")
out=$PWD/build
work=$out/arch
rm -rf "$work"
mkdir -p "$work"

# Names, times and owners are fixed, so the same source always gives the same file.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00Z' \
	--exclude=__pycache__ --exclude=.venv --exclude=packaging/arch --transform "s|^|soc-$version/|" \
	-cf - LICENSE README.md cmd extension go.mod go.sum internal packaging proto | gzip -n9 >"$out/soc-$version.tar.gz"

sum=$(sha256sum "$out/soc-$version.tar.gz" | cut -d' ' -f1)
sed -i "s/^sha256sums=.*/sha256sums=('$sum')/" packaging/arch/PKGBUILD
cp packaging/arch/PKGBUILD packaging/arch/soc-firewall.install "$out/soc-$version.tar.gz" "$work"
cd "$work"
makepkg --printsrcinfo >.SRCINFO
SRCPKGDEST=$out makepkg --source --force
