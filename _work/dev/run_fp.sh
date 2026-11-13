#!/system/bin/sh
cd /data/local/tmp || exit 1
L=/data/local/tmp/r.log
n=${1:-10}
i=1
while [ "$i" -le "$n" ]; do
  FAULT=1 timeout 25 ./t64560stk 0x2738880000 >$L 2>&1
  rc=$?
  fp=`grep -c fault-probe $L`
  ek=`grep -o "exec_ok=[01]" $L`
  zb=`grep -o "zombie: .*" $L`
  echo "R$i rc=$rc fp=$fp $ek $zb"
  i=$((i+1))
done
cat /proc/sys/kernel/random/boot_id
uptime
