#!/system/bin/sh
# $1 = kernel log path on device (default the round log)
L=${1:-/data/local/tmp/l5_r101.log}
P=/sys/fs/pstore/console-ramoops-0
echo "--- user log (last 12 verdict-ish lines) ---"
grep -aE "L5 |victim |child uid|VICTIM IS|probe" $L 2>/dev/null | tail -12
echo "--- crash ---"
grep -a "Internal error" $P | head -1
sed -n "$(grep -n 'Internal error' $P | head -1 | cut -d: -f1),+22p" $P 2>/dev/null | grep -aE "pc :|lr :|root escalation|kernel BUG|Call trace|x1[0-9] |x2[0-9] "