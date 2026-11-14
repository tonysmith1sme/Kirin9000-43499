# One matrix cell from the host; survives a panic + reboot and prints the
# device-side verdict line.  Usage: powershell -File mx_cell.ps1 -Envs "..." -V ".." -Tag m2
param(
    [string]$Envs = "GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 GLK_DRIVE=1 GLK_ARM_CHILD=1",
    [string]$V = "ffffff8000000031",
    [string]$Tag = "m0"
)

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

if (-not (Wait-Device)) { Write-Output "CELL $Tag DEVICE_LOST"; exit 1 }

# adb joins its arguments with spaces; the device shell re-parses them, so the
# env string must stay a single quoted argument.
$cmd = "sh /data/local/tmp/mx_one.sh '$Envs' $V $Tag"
adb shell $cmd 2>&1 | Out-Null

$alive = Wait-Device
if (-not $alive) {
    $null = Wait-Device
    Write-Output "CELL $Tag PANIC"
    exit 0
}

$line = (adb pull /data/local/tmp/matrix.log $env:TEMP\matrix.log 2>$null) | Out-Null
$last = Get-Content $env:TEMP\matrix.log -Encoding UTF8 | Where-Object { $_ -match "^CELL $Tag " } | Select-Object -Last 1
if ($last) { Write-Output $last.Trim() } else { Write-Output "CELL $Tag NORECORD" }
