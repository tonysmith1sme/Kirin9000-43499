#!/system/bin/sh
# Run the page-verify configuration N times and report how many runs actually
# wrote to 0xE60 (e60 == pc == base+0xF00).
N=${1:-10}
i=0
hits=0
while [ $i -lt $N ]; do
  i=$((i + 1))
  out=$(GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
        GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
        GLK_DRIVE=1 GLK_ARM_CHILD=1 GLK_PARENT_PAGE_OFF=F00 \
        GLK_TARGET_PAGE_OFF=E60 GLK_VERIFY_PAGE=1 \
        timeout 90 ./glkV --load-prebuilt-profile ./profile.bin 2>&1)
  e60=$(echo "$out" | grep 'page-after' | head -1 | sed -n 's/.*e60=\([0-9a-f]*\).*/\1/p')
  pc=$(echo "$out" | grep 'arm_child' | head -1 | sed -n 's/.*pc=\([0-9a-f]*\).*/\1/p')
  if [ -n "$e60" ] && [ "$e60" != "0000000000000000" ]; then
    hits=$((hits + 1))
    echo "run $i: WROTE e60=$e60 (pc=$pc)"
  else
    echo "run $i: no write (e60=$e60)"
  fi
done
echo "TOTAL hits=$hits/$N"
