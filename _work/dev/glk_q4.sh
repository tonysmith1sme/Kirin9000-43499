#!/system/bin/sh
# Crash register probe for the fake-cred calibration runs.
# Prints the fault header plus x0..x3 of the first Oops in pstore, and the
# verdict lines of the round log given as $1.
P=/sys/fs/pstore/console-ramoops-0
L=${1:-/data/local/tmp/l5_r107.log}

echo "--- fault header ---"
grep -a "address between" "$P" | head -2
grep -a "pc : from" "$P" | head -2
grep -a "pc : hkip" "$P" | head -2
grep -a "pc : rt_mutex" "$P" | head -2

echo "--- registers ---"
S=$(grep -n "Internal error" "$P" | head -1 | cut -d: -f1)
if [ -n "$S" ]; then
    sed -n "${S},$((S + 60))p" "$P" | grep -a "^.*x0 :" | head -2
    sed -n "${S},$((S + 60))p" "$P" | grep -a "^.*x1 :" | head -2
    sed -n "${S},$((S + 60))p" "$P" | grep -a "^.*x19:" | head -1
fi

echo "--- log verdicts ---"
grep -a "cred copy" "$L" | tail -1
grep -a "cred fake" "$L" | tail -1
grep -a "L5 unshare" "$L" | tail -1
grep -a "child uid" "$L" | tail -1
