#!/bin/bash

REPO="dilluti0n/dpibreak"
# The signing subkey that crates/dpibreak-tray/src/gpg.rs checks.
GPG_KEY="D94F9BFF67274BCE956B98428B37689AEB8B1DB2!"
FILE="sha256sum.txt"
SIG_FILE="$FILE.sig"
KEY_ALIAS="dpibreak"

die() {
    [ $# -eq 0 ] || echo Error: "$@" >&2
    exit 1
}

get_tag() {
    # CI leaves the release as a draft, for this script to publish.
    tag=$(gh release list -R "$REPO" --json tagName,isDraft \
              -q '.[] | select(.isDraft) | .tagName' | head -n1)
    [ -n "$tag" ] || die Failed to find a draft release in $REPO

    echo Draft release: $tag >&2

    echo "$tag"
}

# usage: sign.sh KEYSTORE [TAG]
KEYSTORE="$1"
[ -n "$KEYSTORE" ] || die "usage: $0 KEYSTORE [TAG]"
# It is used after cd.
[ "${KEYSTORE#/}" != "$KEYSTORE" ] || KEYSTORE="$PWD/$KEYSTORE"
TAG="${2:-$(get_tag)}"
UNSIGNED="dpibreak-${TAG#v}-unsigned.apk"
APK="dpibreak-${TAG#v}.apk"
ROOT=$(git rev-parse --show-toplevel) || die
SDK="${ANDROID_HOME:-$(sed -n 's/^sdk\.dir=//p' "$ROOT/android/local.properties" 2>/dev/null)}"
APKSIGNER=$(ls -d "$SDK"/build-tools/*/apksigner 2>/dev/null | sort -V | tail -n1)
[ -r "$KEYSTORE" ] || die "Fail to read $KEYSTORE"
[ -x "$APKSIGNER" ] || die "Set ANDROID_HOME to the Android SDK with build-tools"

WORKDIR=$(mktemp -d)
trap 'git -C "$ROOT" worktree remove --force "$WORKDIR/src" 2>/dev/null; rm -rf $WORKDIR' EXIT

cd "$WORKDIR"

gh release download "$TAG" -R "$REPO" -p "$FILE" -p "$UNSIGNED" || die "Fail to download $TAG from $REPO"

# Build the APK here with the Rustc that CI did, which is in the Android
# buildinfo of the release note as "- **Rustc**: rustc 1.98.1 (...)".
# RUSTC_VERSION is read by the Makefile, which the Android build runs.
rustc=$(gh release view "$TAG" -R "$REPO" --json body -q .body \
            | awk '/^### .*-android\.buildinfo/ { f = 1 }
                   f && /\*\*Rustc\*\*/ { sub(/.*\*\*Rustc\*\*: */, ""); print; exit }')
[ -n "$rustc" ] || die "Fail to find Rustc in the Android buildinfo of $TAG"
if [ "$(rustc --version)" != "$rustc" ]; then
    RUSTC_VERSION=$(echo "$rustc" | cut -d ' ' -f 2)
    export RUSTC_VERSION
fi
git -C "$ROOT" worktree add -q --detach "$WORKDIR/src" "$TAG" || die
(cd src/android && ANDROID_HOME="$SDK" ./gradlew --no-daemon -q assembleRelease) \
    || die "Fail to build $TAG with $rustc"
built=src/android/app/build/outputs/apk/release/app-release-unsigned.apk
cmp -s "$built" "$UNSIGNED" || {
    diff <(unzip -v "$UNSIGNED" | awk '{ print $7, $8 }') \
         <(unzip -v "$built" | awk '{ print $7, $8 }') >&2
    die "$UNSIGNED differs from the one built here"
}

# apksigner asks for the password.
"$APKSIGNER" sign --ks "$KEYSTORE" --ks-key-alias "$KEY_ALIAS" \
    --out "$APK" "$UNSIGNED" || die "Fail to sign $UNSIGNED"
"$APKSIGNER" verify "$APK" || die "Fail to verify $APK"
sha256sum "$APK" >> "$FILE"

gpg --local-user "$GPG_KEY" --output "$SIG_FILE" --detach-sign "$FILE" \
    || die "Fail to sign with $GPG_KEY"
gh release upload "$TAG" -R "$REPO" --clobber "$APK" "$FILE" "$SIG_FILE" \
    || die "Fail to upload to $TAG"
gh release delete-asset "$TAG" "$UNSIGNED" -R "$REPO" -y

read -r -p "Publish $TAG? [y/N] " answer
[ "$answer" = y ] && gh release edit "$TAG" -R "$REPO" --draft=false
