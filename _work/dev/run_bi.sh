#!/system/bin/sh
cd /data/local/tmp || exit 1
L=/data/local/tmp/r.log
n=${1:-10}
BI=0x3eeac44
i=1
echo "before: `cat /proc/sys/kernel/random/boot_id`"
while [ "$i" -le "$n" ]; do
  timeout 25 ./t64560stk 0x2738880000 $BI $BI >$L 2>&1
  rc=$?
  zb=`grep -o "zombie: .*" $L`
  echo "R$i rc=$rc $zb | boot_id=`cat /proc/sys/kernel/random/boot_id`"
  i=$((i+1))
done
