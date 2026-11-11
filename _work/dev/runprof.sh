#!/system/bin/sh
# usage: runprof.sh <profile.bin> <logname>
P="$1"
L="$2"
cd /data/local/tmp/gl || exit 9
rm -f "$L"
./ghostlock --load-prebuilt-profile "./$P" > "$L" 2>&1 &
pid=$!
sleep 4
echo "pid=$pid alive=$(kill -0 $pid 2>/dev/null && echo yes || echo no) size=$(wc -c < "$L")"
head -6 "$L"
sleep 6
echo "after 10s alive=$(kill -0 $pid 2>/dev/null && echo yes || echo no) size=$(wc -c < "$L")"
tail -4 "$L"
