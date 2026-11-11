cd /data/local/tmp/gl
./ghostlock --load-prebuilt-profile ./profile.bin > out4.log 2>&1
rc=$?
echo rc=$rc >> out4.log
wc -c out4.log
