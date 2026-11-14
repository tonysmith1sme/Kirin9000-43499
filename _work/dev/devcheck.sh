#!/system/bin/sh
ls -la /dev/uinput /dev/uhid /dev/tun /dev/watchdog /dev/ashmem 2>/dev/null
echo "=== open tests"
for d in /dev/uinput /dev/uhid /dev/tun /dev/watchdog /dev/ashmem; do
  if [ -e "$d" ]; then
    if head -c 0 "$d" 2>/tmp/e; then
      echo "OPEN OK   $d"
    else
      echo "OPEN FAIL $d : $(cat /tmp/e 2>/dev/null)"
    fi
  fi
done
