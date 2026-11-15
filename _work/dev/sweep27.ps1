# Sweep L5 parameters and report the first CLEAN sample per config.
# A clean sample = the log ends with a `child uid = N` line (SIGPIPE is ignored
# now, so a completed chain always prints it).
$ErrorActionPreference = 'Continue'
$adb = 'adb'
$configs = @(
    @{ name = 'base';        env = @{ SHIFT = '4'; CLEAN = '1'; ONE_CALL = '1' } },
    @{ name = 'nocall';      env = @{ SHIFT = '4'; CLEAN = '1'; ONE_CALL = '0' } },
    @{ name = 'noclean';     env = @{ SHIFT = '4'; CLEAN = '0'; ONE_CALL = '1' } },
    @{ name = 'shift2';      env = @{ SHIFT = '2'; CLEAN = '1'; ONE_CALL = '1' } },
    @{ name = 'shift0';      env = @{ SHIFT = '0'; CLEAN = '1'; ONE_CALL = '1' } }
)

function Wait-Device {
    for ($i = 0; $i -lt 40; $i++) {
        $d = (& $adb devices 2>$null) -join ' '
        if ($d -match "`tdevice") {
            $b = (& $adb shell getprop sys.boot_completed 2>$null) -join ''
            if ($b -match '1') { return $true }
        }
        Start-Sleep -Seconds 5
    }
    return $false
}

foreach ($c in $configs) {
    $sample = $null
    for ($try = 1; $try -le 3 -and -not $sample; $try++) {
        if (-not (Wait-Device)) { continue }
        $tag = "$($c.name)_$try"
        $envStr = ""
        foreach ($k in $c.env.Keys) { $envStr += "$k=$($c.env[$k]) " }
        & $adb shell "sh /data/local/tmp/l5_var.sh $tag '$envStr'" 2>$null | Out-Null
        Start-Sleep -Seconds 2
        $out = (& $adb shell "grep -a 'child uid' /data/local/tmp/lv_$tag.log 2>/dev/null | tail -1" 2>$null) -join ''
        if ($out -match 'child uid') { $sample = $out.Trim() }
        else {
            $tail = (& $adb shell "tail -1 /data/local/tmp/lv_$tag.log 2>/dev/null" 2>$null) -join ''
            Write-Output ("{0} try{1}: no verdict (tail: {2})" -f $c.name, $try, $tail.Trim())
        }
    }
    if ($sample) { Write-Output ("{0} => {1}" -f $c.name, $sample) }
    else { Write-Output ("{0} => no clean sample" -f $c.name) }
}
