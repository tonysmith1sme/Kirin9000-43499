#!/system/bin/sh
# Push-side check + run helper.  The F2FS in /data/local/tmp silently corrupts
# files pushed right after a panic (a truncated binary exits 0 with no output),
# so every run must verify the md5 first.  $1 = binary, $2 = expected md5,
# $3 = runner script.
BIN=$1
WANT=$2
RUN=$3
GOT=$(md5sum "$BIN" 2>/dev/null | cut -d' ' -f1)
if [ "$GOT" != "$WANT" ]; then
    echo "md5 mismatch for $BIN: got=$GOT want=$WANT -- re-push and retry"
    exit 2
fi
chmod 755 "$BIN"
echo "md5 ok ($GOT)"
sh "$RUN"
