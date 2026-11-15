#!/system/bin/sh
# Print the first Call trace of the last panic plus its header.
P=/sys/fs/pstore/console-ramoops-0
S=$(grep -n "Call trace:" $P | head -1 | cut -d: -f1)
echo "start=$S"
sed -n "${S},$((S+12))p" $P