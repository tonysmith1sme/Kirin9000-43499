#!/system/bin/sh
cd /data/local/tmp || exit 1
# 标定 sizeof(struct tty_buffer)：写 s 字节 -> kmalloc(s + hdr)
# 观察哪一档 kmalloc 增长，从档位边界反推 hdr
for s in 180 200 216 220 232 240 248 260 480; do
  echo "### write $s bytes"
  ./media ptmx 600 $s | grep -E 'mode=|kmalloc-(128|192|256|512|1k)'
done
