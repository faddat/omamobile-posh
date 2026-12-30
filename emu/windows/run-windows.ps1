<#
.SYNOPSIS
    Launch Omamobile / Phosh Mobile UEFI+VirtIO images on Windows using QEMU + WHPX.

.DESCRIPTION
    Supports both Windows x86_64 (-M q35, -accel whpx,kernel-irqchip=off) and
    Windows 11 ARM64 (qemu-system-aarch64.exe, -M virt, -accel whpx).
    Defaults safely to 2D virtio-gpu-pci for stock QEMU builds; pass -EnableGL
    when using an MSYS2 ANGLE/VirGL QEMU build.

.EXAMPLE
    .\run-windows.ps1 -Disk .\omarchy-mobile-x86_64.qcow2 -Resolution 540x1200

.EXAMPLE
    .\run-windows.ps1 -Disk .\omarchy-mobile-aarch64.qcow2 -Arch aarch64 -EnableGL -DryRun
#>
[CmdletBinding()]
param(
    [string]$Disk = ".\omarchy-mobile.qcow2",

    [ValidateSet("auto", "x86_64", "aarch64")]
    [string]$Arch = "auto",

    [string]$Resolution = "540x1200",

    [int]$RamMB = 4096,

    [int]$Cpus = 4,

    [int]$SshPort = 2222,

    [int]$OmeshPort = 7474,

    [string]$Firmware = "",

    [switch]$EnableGL,

    [switch]$Headless,

    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# Detect host Windows architecture
$HostRawArch = $env:PROCESSOR_ARCHITECTURE
if ([string]::IsNullOrWhiteSpace($HostRawArch)) {
    $HostRawArch = "AMD64"
}
$HostArch = if ($HostRawArch -match "ARM64|AARCH64") { "aarch64" } else { "x86_64" }

if ($Arch -eq "auto") {
    $Arch = $HostArch
}

if ($Resolution -notmatch "^(\d+)x(\d+)$") {
    throw "Invalid -Resolution '$Resolution'. Expected WxH (e.g. 540x1200 or 1080x2400)."
}
$Width = [int]$Matches[1]
$Height = [int]$Matches[2]

$QemuBin = if ($Arch -eq "aarch64") { "qemu-system-aarch64.exe" } else { "qemu-system-x86_64.exe" }

function Resolve-Edk2Firmware {
    param([string]$TargetArch)
    $Filename = if ($TargetArch -eq "aarch64") { "edk2-aarch64-code.fd" } else { "edk2-x86_64-code.fd" }
    $Candidates = @(
        "C:\Program Files\qemu\share\$Filename",
        "C:\msys64\ucrt64\share\qemu\$Filename",
        "C:\msys64\clangarm64\share\qemu\$Filename",
        "C:\msys64\mingw64\share\qemu\$Filename"
    )
    foreach ($Path in $Candidates) {
        if (Test-Path -LiteralPath $Path) {
            return $Path
        }
    }
    return $Candidates[0]
}

if ([string]::IsNullOrWhiteSpace($Firmware)) {
    $Firmware = Resolve-Edk2Firmware -TargetArch $Arch
}

if (-not $DryRun) {
    if (-not (Get-Command $QemuBin -ErrorAction SilentlyContinue)) {
        throw "$QemuBin not found in PATH. Install QEMU for Windows or MSYS2 QEMU."
    }
    if (-not (Test-Path -LiteralPath $Firmware)) {
        throw "EDK2 UEFI firmware not found at '$Firmware'. Pass -Firmware <path>."
    }
    if (-not (Test-Path -LiteralPath $Disk)) {
        throw "Disk image not found: '$Disk'."
    }
}

$DiskFormat = if ($Disk -match "\.(raw|img)$") { "raw" } else { "qcow2" }

$ArgsList = New-Object System.Collections.Generic.List[string]

if ($Arch -eq "aarch64") {
    $ArgsList.Add("-M")
    $ArgsList.Add("virt")
    if ($Arch -eq $HostArch) {
        $ArgsList.Add("-accel")
        $ArgsList.Add("whpx")
        $ArgsList.Add("-cpu")
        $ArgsList.Add("host")
    } else {
        $ArgsList.Add("-accel")
        $ArgsList.Add("tcg")
        $ArgsList.Add("-cpu")
        $ArgsList.Add("max")
    }
} else {
    $ArgsList.Add("-M")
    $ArgsList.Add("q35")
    if ($Arch -eq $HostArch) {
        $ArgsList.Add("-accel")
        $ArgsList.Add("whpx,kernel-irqchip=off")
        $ArgsList.Add("-cpu")
        $ArgsList.Add("host")
    } else {
        $ArgsList.Add("-accel")
        $ArgsList.Add("tcg")
        $ArgsList.Add("-cpu")
        $ArgsList.Add("max")
    }
}

$CommonArgs = @(
    "-smp", "$Cpus",
    "-m", "$RamMB",
    "-drive", "if=pflash,format=raw,readonly=on,file=$Firmware",
    "-drive", "if=none,id=hd0,file=$Disk,format=$DiskFormat,cache=writeback,discard=unmap",
    "-device", "virtio-blk-pci,drive=hd0",
    "-device", "virtio-rng-pci",
    "-netdev", "user,id=net0,hostfwd=tcp:127.0.0.1:${SshPort}-:22,hostfwd=tcp:127.0.0.1:${OmeshPort}-:7474",
    "-device", "virtio-net-pci,netdev=net0",
    "-device", "virtio-keyboard-pci",
    "-device", "virtio-tablet-pci"
)
foreach ($Item in $CommonArgs) { $ArgsList.Add($Item) }

if ($Headless) {
    $ArgsList.Add("-display")
    $ArgsList.Add("none")
    $ArgsList.Add("-serial")
    $ArgsList.Add("mon:stdio")
} elseif ($EnableGL) {
    # Requires MSYS2 ANGLE/VirGL QEMU build
    $ArgsList.Add("-device")
    $ArgsList.Add("virtio-gpu-gl-pci,xres=$Width,yres=$Height")
    $ArgsList.Add("-display")
    $ArgsList.Add("sdl,gl=es")
} else {
    $ArgsList.Add("-device")
    $ArgsList.Add("virtio-gpu-pci,xres=$Width,yres=$Height")
    $ArgsList.Add("-display")
    $ArgsList.Add("sdl")
}

if ($DryRun) {
    $Rendered = ($ArgsList | ForEach-Object {
        if ($_ -match "\s") { "`"$_`"" } else { $_ }
    }) -join " "
    Write-Output "$QemuBin $Rendered"
    exit 0
}

& $QemuBin @ArgsList
exit $LASTEXITCODE
