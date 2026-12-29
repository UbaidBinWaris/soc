#!/usr/bin/env bash
# Builds the phone app: RethinkDNS at a fixed version, plus patches/ and overlay/.
#
#   ./build.sh            build the app for the phone, signed with your own key
#   ./build.sh debug      build a debug version
#   ./build.sh test       run the tests of the parts added here
#   ./build.sh prepare    only fetch and patch the source
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
source "$here/upstream.env"
src=$here/build/rethink
out=$here/build/apk
key=${SOC_ANDROID_KEY:-$HOME/.config/soc/android.jks}
export ANDROID_HOME=${SOC_ANDROID_SDK:-$HOME/Android/Sdk}

fail() { echo "build.sh: $*" >&2; exit 1; }

prepare() {
    if [[ ! -d $src/.git ]]; then
        git clone --quiet --depth 1 --branch "$UPSTREAM_TAG" "$UPSTREAM_URL" "$src"
    elif ! git -C "$src" cat-file -e "$UPSTREAM_COMMIT^{commit}" 2>/dev/null; then
        git -C "$src" fetch --quiet --depth 1 origin tag "$UPSTREAM_TAG"
    fi
    # A tag can be moved to other code later; a commit cannot.
    [[ $(git -C "$src" rev-parse "$UPSTREAM_TAG^{commit}") == "$UPSTREAM_COMMIT" ]] ||
        fail "$UPSTREAM_TAG is not $UPSTREAM_COMMIT; check upstream.env"

    git -C "$src" checkout --quiet --force "$UPSTREAM_COMMIT"
    git -C "$src" clean --quiet --force -d app/src
    for patch in "$here"/patches/*.patch; do
        git -C "$src" apply "$patch" || fail "$(basename "$patch") does not fit $UPSTREAM_TAG"
    done
    cp -r "$here/overlay/." "$src/"
}

gradle() {
    [[ -d $ANDROID_HOME/platforms ]] || fail "no Android SDK in $ANDROID_HOME"
    (cd "$src" && ./gradlew --console=plain -PfirestackRepo=ossrh "$@")
}

# The key proves that an update comes from you. It stays outside the repository.
make_key() {
    [[ -f $key ]] && return
    mkdir -p "$(dirname "$key")"
    (umask 077 && openssl rand -hex 24 >"$key.pass")
    keytool -genkeypair -keystore "$key" -storetype PKCS12 -alias soc -keyalg EC \
        -groupname secp256r1 -validity 10000 -dname "CN=Soc" -storepass:file "$key.pass" 2>/dev/null
    chmod 600 "$key"
    echo "Made a signing key: $key (and $key.pass). Keep both: without them you cannot update the app."
}

release() {
    prepare
    gradle :app:assembleFdroidFullRelease
    make_key
    local tools abi
    tools=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
    mkdir -p "$out"
    for abi in arm64-v8a x86_64; do
        "$tools/apksigner" sign --ks "$key" --ks-key-alias soc --ks-pass "file:$key.pass" \
            --out "$out/soc-$abi.apk" \
            "$src/app/build/outputs/apk/fdroidFull/release/app-fdroid-full-$abi-release-unsigned.apk"
        "$tools/apksigner" verify "$out/soc-$abi.apk"
    done
    rm -f "$out"/*.idsig
    echo "Built $out/soc-arm64-v8a.apk (phone) and soc-x86_64.apk (emulator)"
}

newer_upstream() {
    local latest
    latest=$(git ls-remote --tags --refs --sort=-v:refname "$UPSTREAM_URL" 'v[0-9]*' 2>/dev/null |
        sed 's|.*/||' | grep -E '^v[0-9.]+$' | head -1) || return 0
    if [[ -n $latest && $latest != "$UPSTREAM_TAG" ]]; then
        echo "Note: RethinkDNS $latest is out; this build uses $UPSTREAM_TAG."
    fi
}

case ${1:-release} in
    release) release; newer_upstream ;;
    debug) prepare; gradle :app:assembleFdroidFullDebug ;;
    test) prepare; gradle :app:testFdroidFullDebugUnitTest --tests 'io.github.ubaidbinwaris.*' ;;
    prepare) prepare ;;
    *) fail "unknown command: $1 (use release, debug, test or prepare)" ;;
esac
