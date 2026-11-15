# Round 88: measure the L5 success rate at a FIXED config.
# Three mutually exclusive outcomes per run (see master log §86):
#   L5      : log contains "child uid = 0" or "L5: VICTIM IS uid 0"
#   clean   : log contains "child uid = 2000"  (chain ran, store did not execute)
#   panic   : no "child uid" line at all (device rebooted mid-chain)
# Also tallies the "L5 crb:" readback verdicts.
param(
    [int]$Runs = 15,
    [string]$Bin  = 'glkM6'
)
$ErrorActionPreference = 'Continue'
$adb = 'adb'

function Wait-Device {
    for ($i = 0; $i -lt 40; $i++) {
        $d = (& $adb devices 2>$null) -join ' '
        if ($d -match "`tdevice") {
            $b = (& $adb shell getprop sys.boot_completed 2>$null) -join ''
            if ($b -match '1') {
                Start-Sleep -Seconds 3
                return $true
            }
        }
        Start-Sleep -Seconds 5
    }
    return $false
}

$tally = @{ L5 = 0; clean = 0; panic = 0; skipped = 0 }
$crbExec = 0; $crbNo = 0; $uids = @{}

if (-not (Wait-Device)) { Write-Output 'device not attached; aborting'; exit 1 }

for ($i = 1; $i -le $Runs; $i++) {
    $tag = 'r{0:D2}' -f $i
    & $adb shell "sh /data/local/tmp/l5_rate.sh $tag" 2>$null | Out-Null
    Start-Sleep -Seconds 2

    $log = (& $adb shell "cat /data/local/tmp/rt_$tag.log 2>/dev/null" 2>$null) -join "`n"
    if (-not $log -or $log.Trim().Length -eq 0) {
        # either the device rebooted, or the log never reached flash
        if (-not (Wait-Device)) {
            $tally.panic++
            Write-Output ("{0}: panic (device came back after reboot)" -f $tag)
            continue
        }
        $tally.skipped++
        Write-Output ("{0}: no log at all (device alive) - skipped" -f $tag)
        continue
    }

    $uidLine = ([regex]::Matches($log, 'child uid = \d+') | Select-Object -Last 1)
    $crb = [regex]::Matches($log, 'L5 crb:.*')
    foreach ($c in $crb) {
        if ($c.Value -match 'STORE EXECUTED') { $crbExec++ } else { $crbNo++ }
    }

    if ($log -match 'L5: VICTIM IS uid 0') {
        $tally.L5++
        Write-Output ("{0}: *** L5 ***" -f $tag)
    }
    elseif ($uidLine -and $uidLine.Value -match '= 0$') {
        $tally.L5++
        Write-Output ("{0}: *** L5 (uid 0) ***" -f $tag)
    }
    elseif ($uidLine) {
        $tally.clean++
        $k = $uidLine.Value
        if ($uids.ContainsKey($k)) { $uids[$k]++ } else { $uids[$k] = 1 }
        $verdict = if ($crb.Count -gt 0) { $crb[-1].Value } else { 'no crb line' }
        Write-Output ("{0}: clean {1} | {2}" -f $tag, $k, $verdict)
    }
    else {
        $tally.panic++
        Write-Output ("{0}: panic (log has no verdict)" -f $tag)
    }
}

$total = $tally.L5 + $tally.clean + $tally.panic
Write-Output ''
Write-Output '==== rate88 summary ===='
Write-Output ("runs={0} total={1} L5={2} clean={3} panic={4} skipped={5}" -f `
    $Runs, $total, $tally.L5, $tally.clean, $tally.panic, $tally.skipped)
if ($total -gt 0) {
    Write-Output ("L5 rate    = {0:P0}" -f ($tally.L5 / $total))
    Write-Output ("clean rate = {0:P0}" -f ($tally.clean / $total))
    Write-Output ("panic rate = {0:P0}" -f ($tally.panic / $total))
}
Write-Output ("crb readback: STORE EXECUTED={0} DID NOT EXECUTE={1}" -f $crbExec, $crbNo)
foreach ($k in $uids.Keys) { Write-Output ("  uid line '{0}' x{1}" -f $k, $uids[$k]) }
