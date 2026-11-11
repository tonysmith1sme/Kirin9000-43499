#!/system/bin/sh
cd /data/local/tmp/gl || exit 9
echo "== no args"
./ghostlock; echo "rc=$?"
echo "== garbage profile"
head -c 64 /dev/urandom > junk.bin
./ghostlock --load-prebuilt-profile ./junk.bin; echo "rc=$?"
echo "== profileA"
./ghostlock --load-prebuilt-profile ./profileA.bin; echo "rc=$?"
echo "== sizes/sha"
ls -l profile*.bin
sha256sum profileA.bin profileB.bin profileC.bin 2>/dev/null
