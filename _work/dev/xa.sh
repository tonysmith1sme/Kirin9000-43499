#!/system/bin/sh
cd /data/local/tmp
for s in 2048 4096 8192 16384 20480 65536; do
  ./xaorder $s 1
done
