#!/system/bin/sh
f=/sys/fs/pstore/console-ramoops-0
line=$(grep "Unable to handle" "$f" | tail -1)
echo "$line"
pid=$(echo "$line" | sed -n 's/.*pid:\([0-9]*\).*/\1/p')
echo "pid=$pid"
grep "pid:$pid" "$f" | grep -E "pc :|lr :|x0 :|x19:|x25:|x21:" | head -8
