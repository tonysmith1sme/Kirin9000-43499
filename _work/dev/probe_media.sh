#!/system/bin/sh
cd /data/local/tmp
for i in 2 40 1; do
  echo "--- v6msf ifidx=$i"
  ./m256probe v6msf 40 15 $i
done
echo "--- md5"
./m256probe md5 40
echo "--- ip4msf"
./m256probe ip4msf 40 10
