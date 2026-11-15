# Round 91 sweep: pid0-first L5 attempts across reboots.
# Each attempt either prints a verdict or panics the phone (the chain faults
# ~half the time at rt_mutex_adjust_prio_chain+0x1f8); a panic costs one reboot,
# so the loop waits for boot_completed between attempts and stops as soon as the
# victim reports uid 0.
param([int]$Attempts = 6)
$ErrorActionPreference = 'Continue'
$adb = 'adb'

function Wait-Boot {
    for ($i = 0; $i -lt 60; $i++) {
        $d = (& $adb devices 2>$null) -join ' '
        if ($d -match "`tdevice") {
            $b = (& $adb shell getprop sys.boot_completed 2>$null) -join ''
            if ($b -match '1') { Start-Sleep -Seconds 4; return $true }
        }
        Start-Sleep -Seconds 5
    }
    return $false
}

for ($n = 1; $n -le $Attempts; $n++) {
    if (-not (Wait-Boot)) { Write-Output "attempt ${n}: device never booted"; break }
    Write-Output "=== attempt $n ==="
    $null = & $adb shell "sh /data/local/tmp/l5_pid0.sh" 2>&1
    Start-Sleep -Seconds 2
    $log = (& $adb shell "cat /data/local/tmp/l5_r91.log 2>/dev/null" 2>$null) -join "`n"
    if (-not $log -or $log.Length -lt 200) {
        Write-Output "attempt ${n}: panic (no log survived)"
        continue
    }
    $uid = ([regex]::Matches($log, 'child uid = \d+') | Select-Object -Last 1)
    $pid0 = ([regex]::Matches($log, 'L5: pid0-first verdict=\d+') | Select-Object -Last 1)
    if ($pid0) { Write-Output ("  " + $pid0.Value) }
    if ($log -match 'VICTIM IS uid 0') {
        Write-Output "  *** L5 REACHED ***"
        break
    }
    if ($uid) { Write-Output ("  " + $uid.Value) } else { Write-Output "  no uid verdict yet" }
}
