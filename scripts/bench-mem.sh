#!/bin/sh
#
# Measure the memory of dpibreak and the sudo that launches it, after
# opening HTTPS connections to every domain in scripts/urls.txt.
#     scripts/bench-mem.sh
#     DPIBREAK=/usr/local/bin/dpibreak scripts/bench-mem.sh

DPIBREAK=${DPIBREAK:-dpibreak}
URLS="$(dirname "$0")/urls.txt"

die() {
    echo Error: "$@" >&2
    exit 1
}

pgrep -x dpibreak >/dev/null && die dpibreak is already running
sudo -v || die sudo failed

sudo "$DPIBREAK" >/dev/null 2>&1 &
outer=$!
sleep 1
# sudo forks a monitor process with use_pty; without it, dpibreak is
# the direct child.
pids=$outer
child=$(pgrep -P "$outer")
while [ -n "$child" ]; do
    pids="$pids $child"
    dpid=$child
    child=$(pgrep -P "$child")
done
[ -n "$dpid" ] || die failed to start "$DPIBREAK"

tail -n +2 "$URLS" |
    xargs -P 32 -I{} curl -s -o /dev/null -m 8 -w '%{http_code}\n' https://{}/ |
    awk '$1 != "000" { n++ } END { print n+0 " of " NR " answered" }'

for p in $pids; do
    echo "== $p $(tr '\0' ' ' < /proc/"$p"/cmdline)"
    grep -E '^(VmHWM|VmRSS|RssAnon|RssFile|VmSize)' /proc/"$p"/status
    awk '{ printf "CPU:\t%.2f s\n", ($14 + $15) / '"$(getconf CLK_TCK)"' }' \
        /proc/"$p"/stat
done

sudo kill "$dpid"
wait
