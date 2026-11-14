# Sweep GLK_SHIFT with ORDERED and classify each run by uptime (a reboot proves
# a panic even when the adb poll never sees the device disappear).
param([string]$Shifts = "-2,-1,0,1,2,3", [string]$Extra = "")

function Wait-Device {
    for ($i = 0; $i -lt 90; $i++) {
        $d = (adb devices 2>$null) -join ' '
        if ($d -match '\tdevice') {
            $b = (adb shell getprop sys.boot_completed 2>$null) -join ''
            if ($b -match '1') { return $true }
        }
        Start-Sleep -Seconds 4
    }
    return $false
}

function Get-Uptime {
    $u = (adb shell 'cat /proc/uptime' 2>$null) -join ''
    if ($u -match '^\s*([0-9.]+)') { return [double]$Matches[1] }
    return -1
}

$base = "GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 GLK_DRIVE=1 GLK_ARM_CHILD=1 GLK_ORDERED=1"

foreach ($sh in ($Shifts -split ',')) {
    if (-not (Wait-Device)) { Write-Output "shift=$sh DEVICE_LOST"; continue }
    $u0 = Get-Uptime
    $b0 = ((adb shell 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
    $tag = "sw" + $sh.Replace('-', 'n')
    $envs = "$base GLK_SHIFT=$sh $Extra"
    $cmd = "sh /data/local/tmp/mx_one.sh '$envs' ffffff8000000" + ("{0:x3}" -f (240 + [int]$sh)) + " $tag"
    adb shell $cmd 2>&1 | Out-Null
    $null = Wait-Device
    $u1 = Get-Uptime
    $b1 = ((adb shell 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
    if ($u1 -ge 0 -and $u0 -ge 0 -and $u1 -lt $u0) {
        adb shell 'cat /sys/fs/pstore/console-ramoops-0' 2>$null | Out-File -Encoding utf8 "$env:TEMP\ps_$tag.txt"
        $t = Get-Content "$env:TEMP\ps_$tag.txt" -Raw
        $fa = ''; $site = ''
        if ($t -match 'Unable to handle kernel[^\n]*virtual address ([0-9a-f]+)') { $fa = $Matches[1] }
        if ($t -match 'rt_mutex_adjust_prio_chain\+0x([0-9a-f]+)') { $site = $Matches[1] }
        Write-Output "shift=$sh PANIC uptime=$u0->$u1 fault=0x$fa site=+0x$site"
    } elseif ($b0 -ne $b1) {
        Write-Output "shift=$sh LANDED uptime=$u1 boot_id $b0 -> $b1"
    } else {
        Write-Output "shift=$sh NOCHANGE uptime=$u0->$u1"
    }
}
