#!/system/bin/sh
cd /data/local/tmp/gl || exit 9
rm -f rc.log
./ghostlock --load-prebuilt-profile ./profileA.bin > rc.log 2>&1 &
pid=$!
wait $pid
echo "rc=$? size=$(wc -c < rc.log)" >> rc.log
cat rc.log
