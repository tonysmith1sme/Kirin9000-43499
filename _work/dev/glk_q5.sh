#!/system/bin/sh
# Print the header of the newest Oops: exception line, pc, lr and the x0/x1 pair.
P=/sys/fs/pstore/console-ramoops-0
S=$(grep -n "Internal error" "$P" | head -1 | cut -d: -f1)
if [ -z "$S" ]; then
    echo "no oops in pstore"
    exit 0
fi
sed -n "$((S - 2)),$((S + 40))p" "$P" | grep -aE "Internal error|pc : |lr : |x0 :|x1 :|Call trace|^\[.*\] [a-z_]+\\+0x"
