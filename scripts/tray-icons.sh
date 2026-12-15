#!/bin/sh
#
# Make the icons of dpibreak-tray from its res/tray.svg: on.ico as it
# is, and off.ico in its grey levels. on.ico is also the icon of the exe, hence the
# larger sizes. Needs rsvg-convert and icotool of icoutils.

set -eu

cd "$(dirname "$0")/.."
out=crates/dpibreak-tray/res
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cp "$out/tray.svg" "$tmp/on.svg"
sed 's/#002139/#1C1C1C/; s/#F8B32D/#B8B8B8/' "$out/tray.svg" > "$tmp/off.svg"

for icon in on off; do
    pngs=
    # The notification area takes 16 px at 100% scale up to 48 at 300%;
    # Explorer and the Start menu take up to 256.
    for size in 16 20 24 32 40 48 64; do
        rsvg-convert -w $size -h $size "$tmp/$icon.svg" -o "$tmp/$icon-$size.png"
        pngs="$pngs $tmp/$icon-$size.png"
    done
    # 256 px as PNG, as Windows takes it, rather than a bitmap 4x larger.
    rsvg-convert -w 256 -h 256 "$tmp/$icon.svg" -o "$tmp/$icon-256.png"
    # shellcheck disable=SC2086
    icotool -c -o "$out/$icon.ico" $pngs --raw="$tmp/$icon-256.png"
done
