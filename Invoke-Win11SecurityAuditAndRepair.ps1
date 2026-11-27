<#PSScriptInfo

.VERSION 2.1.0

.GUID 3eeebd41-5696-41bf-8337-2f9956ec15ea

.AUTHOR waresoft

.COMPANYNAME waresoft

.COPYRIGHT (c) 2026 waresoft. All rights reserved.

.TAGS powershell windows security-audit system-repair windows-update bitlocker controlled-folder-access unquoted-service-paths smart-health fluent-ui self-elevating

.LICENSEURI https://opensource.org/licenses/MIT

.PROJECTURI https://github.com/2civics/Security-Audit-System-Repair-Studio

.RELEASENOTES
v2.1.0
- Removed all hardcoded Windows 11 strings; OS name, edition, release version, build.UBR, and architecture are dynamically detected at runtime.
- Hidden console startup for both standalone launches and the UAC-elevated host process (-WindowStyle Hidden + Win32 ShowWindow SW_HIDE for owned consoles).

v2.0.0
- Redesigned into an interactive Windows Fluent Design WPF studio with zero external dependencies.
- Full compatibility with Windows PowerShell 5.1 and PowerShell 7.x.
- Runs ONLY Phase 1 security, hardware, event log, and repair-readiness scans on startup.
- Added option to run all 12 repairs sequentially or trigger any individual repair manually via async background runspaces.
- Replaced direct rd /s /q Windows.old deletion with the official cleanmgr.exe Previous Installations VolumeCaches handler.

#>

# =======================================================================

# SCRIPT:  Invoke-WinSecurityAuditAndRepair.ps1

# TITLE:   Windows Security Audit & System Repair Studio

# =======================================================================

<#
.DESCRIPTION
    A clean, modern Windows health check and PC repair tool. On launch, it safely scans your security settings, drive health, and recent system errors without changing anything. From there, you can fix everything at once or pick individual cleanups, like resetting Windows Update, clearing clutter, or safely removing old upgrade files.
#>

param(
    [switch]$HiddenHost
)

# =======================================================================
# 1. WIN32 CONSOLE HIDE & DWM DARK TITLE BAR HELPERS (PS 5.1 & PS 7.x)
# =======================================================================
try {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class FluentWinHelper {
    [DllImport("dwmapi.dll", PreserveSig = true)]
    public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetConsoleWindow();

    [DllImport("kernel32.dll")]
    public static extern uint GetConsoleProcessList(uint[] processList, uint processCount);

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    public static void HideConsoleIfOwned(bool forceIfNotTerminal) {
        try {
            bool inWindowsTerminal = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WT_SESSION"));
            if (inWindowsTerminal && !forceIfNotTerminal) {
                return;
            }
            uint[] pids = new uint[4];
            uint count = GetConsoleProcessList(pids, 4);
            if (count <= 1 || (forceIfNotTerminal && !inWindowsTerminal)) {
                IntPtr hConsole = GetConsoleWindow();
                if (hConsole != IntPtr.Zero) {
                    ShowWindow(hConsole, 0); // SW_HIDE
                }
            }
        } catch { }
    }

    public static void ApplyDarkTitleBar(IntPtr hwnd) {
        if (hwnd == IntPtr.Zero) return;
        int useDark = 1;
        DwmSetWindowAttribute(hwnd, 20, ref useDark, Marshal.SizeOf(typeof(int)));
        int captionColor = 0x0017110B; // COLORREF BGR for #0B1117
        DwmSetWindowAttribute(hwnd, 35, ref captionColor, Marshal.SizeOf(typeof(int)));
        int borderColor = 0x00443024;  // COLORREF BGR for #243044
        DwmSetWindowAttribute(hwnd, 34, ref borderColor, Marshal.SizeOf(typeof(int)));
    }
}
"@ -ErrorAction SilentlyContinue
} catch { }

try { [FluentWinHelper]::HideConsoleIfOwned([bool]$HiddenHost) } catch { }

# =======================================================================
# 2. AUTO-ELEVATION & STA HOST PRESERVATION (HIDDEN ELEVATED CONSOLE)
# =======================================================================
$CurrentUser = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$IsAdmin     = $CurrentUser.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$IsSTA       = ([System.Threading.Thread]::CurrentThread.ApartmentState -eq 'STA')

if (-not $IsAdmin -or -not $IsSTA) {
    if ($PSCommandPath) {
        $HostExe = $null
        try {
            $HostExe = (Get-Process -Id $PID -ErrorAction Stop).Path
        } catch { }
        if (-not $HostExe) {
            if ($PSVersionTable.PSEdition -eq 'Core') {
                $HostExe = "pwsh.exe"
            } else {
                $HostExe = "powershell.exe"
            }
        }

        $ArgList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-STA', '-File', "`"$PSCommandPath`"", '-HiddenHost')
        if (-not $IsAdmin) {
            Start-Process -FilePath $HostExe -ArgumentList $ArgList -Verb RunAs -WindowStyle Hidden
        } else {
            Start-Process -FilePath $HostExe -ArgumentList $ArgList -WindowStyle Hidden
        }
        Exit
    } else {
        Write-Warning "Administrator privileges and STA mode are required. Please save and run this .ps1 script as Administrator."
        Exit
    }
}

$ErrorActionPreference = "Continue"

# =======================================================================
# 3. LOAD WPF ASSEMBLIES
# =======================================================================
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

# =======================================================================
# 4. REPAIR CATALOG METADATA (12 MODULES)
# =======================================================================
$Script:RepairCatalog = @(
    [PSCustomObject]@{
        Id          = 1
        Key         = "WinUpdate"
        Title       = "Windows Update Cache Reset"
        Category    = "Updates"
        Badge       = "Cycles Services"
        BadgeTone   = "Info"
        Caution     = $false
        Description = "Stops wuauserv, bits, cryptsvc, and appidsvc; purges legacy .bak/.old caches; renames SoftwareDistribution & catroot2; restarts services."
    },
    [PSCustomObject]@{
        Id          = 2
        Key         = "TempNet"
        Title       = "Temp, Recycle Bin & Network Reset"
        Category    = "Cleanup & Net"
        Badge       = "Safe Cleanup"
        BadgeTone   = "Success"
        Caution     = $false
        Description = "Clears User, System, and LocalAppData Temp folders, empties the Recycle Bin, flushes DNS client cache, clears ARP, and reloads NetBIOS."
    },
    [PSCustomObject]@{
        Id          = 3
        Key         = "DeliveryOpt"
        Title       = "Delivery Optimization Cache"
        Category    = "Updates"
        Badge       = "Cycles dosvc"
        BadgeTone   = "Info"
        Caution     = $false
        Description = "Stops the Delivery Optimization service (dosvc), purges peer/update delivery cache files, and restarts dosvc."
    },
    [PSCustomObject]@{
        Id          = 4
        Key         = "PkgCaches"
        Title       = "Package Manager Caches"
        Category    = "Packages"
        Badge       = "Safe Cleanup"
        BadgeTone   = "Success"
        Caution     = $false
        Description = "Purges cached metadata/downloads for UniGetUI, winget, Chocolatey, npm, and pip when installed on this system."
    },
    [PSCustomObject]@{
        Id          = 5
        Key         = "CrashDumps"
        Title       = "Crash Dumps, WER & CBS Logs"
        Category    = "Diagnostics"
        Badge       = "Safe Cleanup"
        BadgeTone   = "Success"
        Caution     = $false
        Description = "Removes Windows Minidumps, MEMORY.DMP, Windows Error Reporting queues, and old CBS servicing log files."
    },
    [PSCustomObject]@{
        Id          = 6
        Key         = "Prefetch"
        Title       = "Windows Prefetch Cache"
        Category    = "Performance"
        Badge       = "Safe Cleanup"
        BadgeTone   = "Success"
        Caution     = $false
        Description = "Clears stale .pf entries from C:\Windows\Prefetch so Windows rebuilds fresh launch profiles."
    },
    [PSCustomObject]@{
        Id          = 7
        Key         = "ShellCaches"
        Title       = "Font, Icon & Thumbnail Caches"
        Category    = "Shell & UI"
        Badge       = "Cycles FontCache"
        BadgeTone   = "Info"
        Caution     = $false
        Description = "Stops FontCache service, clears FontCache, GDIPFONTCACHEV1.DAT, Explorer thumbcache_*.db & iconcache_*.db, and restarts FontCache."
    },
    [PSCustomObject]@{
        Id          = 8
        Key         = "EventLogs"
        Title       = "Flush Windows Event Viewer Logs"
        Category    = "Logs"
        Badge       = "Clears Logs"
        BadgeTone   = "Warn"
        Caution     = $true
        CautionNote = "This will clear all populated Windows Event Viewer logs via wevtutil.exe. Your current 24h audit snapshot remains visible in this studio."
        Description = "Flushes populated Windows Event Viewer channels via wevtutil.exe to reclaim space and establish a clean diagnostic baseline."
    },
    [PSCustomObject]@{
        Id          = 9
        Key         = "WindowsOld"
        Title       = "Official Windows.old Cleanup"
        Category    = "OS Upgrade"
        Badge       = "Official Cleanmgr"
        BadgeTone   = "Warn"
        Caution     = $true
        CautionNote = "Uses Windows Disk Cleanup (cleanmgr.exe / Previous Installations) to officially remove C:\Windows.old. This permanently removes your ability to roll back to the previous Windows version."
        Description = "Invokes cleanmgr.exe using the official HKLM VolumeCaches 'Previous Installations' handler (SetupCln.dll) and cleans up temporary StateFlags afterward."
    },
    [PSCustomObject]@{
        Id          = 10
        Key         = "ShadowCopy"
        Title       = "Purge Oldest Volume Shadow Copy"
        Category    = "Storage"
        Badge       = "VSS Cleanup"
        BadgeTone   = "Warn"
        Caution     = $true
        CautionNote = "This deletes the oldest Volume Shadow Copy (restore point snapshot) on drive C: via vssadmin. Newer snapshots remain intact."
        Description = "Runs 'vssadmin delete shadows /for=C: /oldest /quiet' to free space from the oldest restore snapshot on C:."
    },
    [PSCustomObject]@{
        Id          = 11
        Key         = "OptimizeVol"
        Title       = "Optimize Fixed Drives (TRIM / Defrag)"
        Category    = "Storage"
        Badge       = "Storage Health"
        BadgeTone   = "Success"
        Caution     = $false
        Description = "Runs Optimize-Volume (-ReTrim -Defrag) across all fixed volumes with assigned drive letters."
    },
    [PSCustomObject]@{
        Id          = 12
        Key         = "Defender"
        Title       = "Update Defender & Refresh Status"
        Category    = "Security"
        Badge       = "Security Sync"
        BadgeTone   = "Info"
        Caution     = $false
        Description = "Updates Microsoft Defender antivirus signatures (Update-MpSignature) and refreshes live Defender status telemetry."
    }
)

# =======================================================================
# 5. SYNCHRONIZED STATE FOR BACKGROUND RUNSPACES (THREAD-SAFE)
# =======================================================================
$Script:Sync = [hashtable]::Synchronized(@{
    IsBusy           = $false
    ActiveTaskName   = ""
    LogQueue         = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[psobject]')
    RepairEventQueue = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[psobject]')
    ScanResult       = $null
    ScanComplete     = $false
    BatchComplete    = $false
    SingleComplete   = $false
    LastError        = $null
    RepairsDone      = 0
    RepairsTotal     = 0
    RepairStateMap   = @{}
})

foreach ($item in $Script:RepairCatalog) {
    $Script:Sync.RepairStateMap[$item.Id] = [PSCustomObject]@{
        Status  = "Pending"
        Message = "Not run yet"
        Time    = ""
    }
}

# =======================================================================
# 6. SHARED WORKER SCRIPT DEFINITIONS (INJECTED INTO BACKGROUND RUNSPACE)
# =======================================================================
$Script:WorkerFunctions = @'
function Write-SyncLog {
    param(
        [string]$Message,
        [ValidateSet("INFO","RUN","OK","WARN","ERR")]
        [string]$Level = "INFO"
    )
    $ts = (Get-Date).ToString("HH:mm:ss")
    $Sync.LogQueue.Enqueue([PSCustomObject]@{
        Time    = $ts
        Level   = $Level
        Message = $Message
    })
}

function Invoke-SystemAuditScan {
    Write-SyncLog "Starting non-destructive Phase 1 Security & Health Audit..." "RUN"

    $computerName = $env:COMPUTERNAME
    $osInfo = $null
    try { $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { }

    $cvReg = $null
    try { $cvReg = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop } catch { }

    $osCaption = if ($osInfo -and $osInfo.Caption) {
        ([string]$osInfo.Caption).Trim()
    } elseif ($cvReg -and $cvReg.ProductName) {
        ([string]$cvReg.ProductName).Trim()
    } else {
        [string][System.Environment]::OSVersion.VersionString
    }
    $osShort = ($osCaption -replace '^(?i)Microsoft\s+', '').Trim()

    $osDisplayVer = ""
    if ($cvReg) {
        if ($cvReg.DisplayVersion) { $osDisplayVer = [string]$cvReg.DisplayVersion }
        elseif ($cvReg.ReleaseId)  { $osDisplayVer = [string]$cvReg.ReleaseId }
    }

    $buildNum = if ($osInfo -and $osInfo.BuildNumber) {
        [string]$osInfo.BuildNumber
    } elseif ($cvReg -and $cvReg.CurrentBuildNumber) {
        [string]$cvReg.CurrentBuildNumber
    } else {
        [string][System.Environment]::OSVersion.Version.Build
    }
    $ubr = if ($cvReg -and $null -ne $cvReg.UBR) { ".$($cvReg.UBR)" } else { "" }
    $osBuildFull = "$buildNum$ubr"
    $osArch = if ($osInfo -and $osInfo.OSArchitecture) { [string]$osInfo.OSArchitecture } else { "" }

    $uptimeStr = "Unavailable"
    if ($osInfo -and $osInfo.LastBootUpTime) {
        $span = (Get-Date) - $osInfo.LastBootUpTime
        $uptimeStr = "{0}d {1}h {2}m" -f $span.Days, $span.Hours, $span.Minutes
    }

    Write-SyncLog "Detected OS: $osShort $(if ($osDisplayVer) { $osDisplayVer }) (Build $osBuildFull)" "INFO"

    # 1. BitLocker Status
    Write-SyncLog "Auditing BitLocker encryption on C:..." "INFO"
    $bitLocker = [PSCustomObject]@{
        Available            = $false
        MountPoint           = "C:"
        VolumeStatus         = "Unavailable"
        ProtectionStatus     = "Unknown"
        EncryptionPercentage = 0
        Tone                 = "Warn"
        Detail               = "BitLocker module unavailable or drive C: not managed."
    }
    try {
        $bl = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop
        $tone = "Warn"
        if ($bl.VolumeStatus -eq 'FullyEncrypted' -and $bl.ProtectionStatus -eq 'On') {
            $tone = "Ok"
        } elseif ($bl.VolumeStatus -eq 'FullyDecrypted') {
            $tone = "Warn"
        }
        $bitLocker = [PSCustomObject]@{
            Available            = $true
            MountPoint           = [string]$bl.MountPoint
            VolumeStatus         = [string]$bl.VolumeStatus
            ProtectionStatus     = [string]$bl.ProtectionStatus
            EncryptionPercentage = [int]$bl.EncryptionPercentage
            Tone                 = $tone
            Detail               = "Protection: $($bl.ProtectionStatus) | Status: $($bl.VolumeStatus)"
        }
    } catch {
        Write-SyncLog "BitLocker check note: $($_.Exception.Message)" "WARN"
    }

    # 2. Controlled Folder Access & Defender Status
    Write-SyncLog "Auditing Microsoft Defender & Controlled Folder Access..." "INFO"
    $cfaLabel = "Unavailable"
    $cfaTone  = "Warn"
    $rtpLabel = "Unavailable"
    $rtpTone  = "Warn"
    $sigAge   = "N/A"
    $scanAge  = "N/A"
    $defAvail = $false

    try {
        $mpPref = Get-MpPreference -ErrorAction Stop
        $cfaVal = $mpPref.EnableControlledFolderAccess
        switch ($cfaVal) {
            1 { $cfaLabel = "Enabled";    $cfaTone = "Ok" }
            2 { $cfaLabel = "Audit Mode"; $cfaTone = "Warn" }
            default { $cfaLabel = "Disabled"; $cfaTone = "Fail" }
        }
    } catch {
        Write-SyncLog "Controlled Folder Access query note: $($_.Exception.Message)" "WARN"
    }

    try {
        $mpStat = Get-MpComputerStatus -ErrorAction Stop
        $defAvail = $true
        if ($mpStat.RealTimeProtectionEnabled) {
            $rtpLabel = "Active"
            $rtpTone  = "Ok"
        } else {
            $rtpLabel = "Disabled"
            $rtpTone  = "Fail"
        }
        $sigAge  = "$($mpStat.AntivirusSignatureAge) day(s)"
        $scanAge = if ($mpStat.QuickScanAge -gt 3650) { "Never / Unknown" } else { "$($mpStat.QuickScanAge) day(s) ago" }
    } catch {
        Write-SyncLog "Defender status query note: $($_.Exception.Message)" "WARN"
    }

    $defenderInfo = [PSCustomObject]@{
        Available    = $defAvail
        CFALabel     = $cfaLabel
        CFATone      = $cfaTone
        RTPLabel     = $rtpLabel
        RTPTone      = $rtpTone
        SignatureAge = $sigAge
        QuickScanAge = $scanAge
    }

    # 3. Drive SMART Health
    Write-SyncLog "Evaluating Physical Disk SMART health..." "INFO"
    $drives = @()
    try {
        $rawDisks = Get-PhysicalDisk -ErrorAction Stop
        foreach ($d in $rawDisks) {
            $sizeGb = [math]::Round(($d.Size / 1GB), 0)
            $dTone = if ($d.HealthStatus -eq 'Healthy') { "Ok" } else { "Fail" }
            $drives += [PSCustomObject]@{
                DeviceId    = [string]$d.DeviceId
                Model       = [string]$d.FriendlyName
                MediaType   = [string]$d.MediaType
                BusType     = [string]$d.BusType
                SizeGB      = "$sizeGb GB"
                Health      = [string]$d.HealthStatus
                Operational = [string]$d.OperationalStatus
                Tone        = $dTone
            }
        }
    } catch {
        Write-SyncLog "PhysicalDisk query failed: $($_.Exception.Message)" "WARN"
    }

    # 4. Unquoted Service Paths (LPE Scan)
    Write-SyncLog "Scanning Win32_Service for unquoted service paths..." "INFO"
    $unquotedList = @()
    try {
        $svcs = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object {
            $_.PathName -and
            $_.PathName -notmatch '^"' -and
            $_.PathName -match ' ' -and
            $_.PathName -notmatch '(?i)^C:\\Windows\\'
        }
        foreach ($s in $svcs) {
            $unquotedList += [PSCustomObject]@{
                Name        = [string]$s.Name
                DisplayName = [string]$s.DisplayName
                State       = [string]$s.State
                StartMode   = [string]$s.StartMode
                PathName    = [string]$s.PathName
            }
        }
    } catch {
        Write-SyncLog "Unquoted service path scan note: $($_.Exception.Message)" "WARN"
    }

    # 5. 24-Hour Critical/Error/Warning Event Logs (Read-Only)
    Write-SyncLog "Harvesting last 24 hours of Critical, Error, and Warning events..." "INFO"
    $eventsList = @()
    $critCount  = 0
    $errCount   = 0
    $warnCount  = 0
    try {
        $startTime = (Get-Date).AddDays(-1)
        $rawEvents = Get-WinEvent -FilterHashtable @{
            LogName   = 'System', 'Application'
            Level     = 1, 2, 3
            StartTime = $startTime
        } -MaxEvents 40 -ErrorAction Stop

        foreach ($ev in $rawEvents) {
            $lvlLabel = switch ($ev.Level) {
                1 { $critCount++; "Critical" }
                2 { $errCount++;  "Error" }
                3 { $warnCount++; "Warning" }
                default { "Info" }
            }
            $msg = if ($ev.Message) { ($ev.Message -replace "\r\n|\r|\n", " ").Trim() } else { "(No event message)" }
            if ($msg.Length -gt 240) { $msg = $msg.Substring(0, 237) + "..." }
            $eventsList += [PSCustomObject]@{
                TimeCreated = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                Level       = $lvlLabel
                LevelNum    = [int]$ev.Level
                LogName     = [string]$ev.LogName
                Source      = [string]$ev.ProviderName
                EventId     = [int]$ev.Id
                Message     = $msg
            }
        }
    } catch {
        Write-SyncLog "No Critical/Error/Warning events found in the last 24 hours." "OK"
    }

    # 6. Read-Only Repair Readiness Telemetry
    Write-SyncLog "Checking repair readiness & upgrade remnants (read-only)..." "INFO"
    $winOldPath = Join-Path $env:SystemDrive "Windows.old"
    $winOldExists = Test-Path -LiteralPath $winOldPath
    $winOldCreated = if ($winOldExists) {
        try { (Get-Item -LiteralPath $winOldPath -Force -ErrorAction Stop).CreationTime.ToString("yyyy-MM-dd") } catch { "Present" }
    } else { "Not Present" }

    $pkgTools = @()
    if (Test-Path "$env:LocalAppData\UniGetUI") { $pkgTools += "UniGetUI" }
    if (Test-Path "$env:LocalAppData\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\cache") { $pkgTools += "winget" }
    if (Get-Command choco -ErrorAction SilentlyContinue) { $pkgTools += "choco" }
    if (Get-Command npm   -ErrorAction SilentlyContinue) { $pkgTools += "npm" }
    if (Get-Command pip   -ErrorAction SilentlyContinue) { $pkgTools += "pip" }
    $pkgSummary = if ($pkgTools.Count -gt 0) { $pkgTools -join ", " } else { "None detected" }

    $fixedVolumes = @()
    try {
        $fixedVolumes = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter } | ForEach-Object { "$($_.DriveLetter):" })
    } catch { }
    $volSummary = if ($fixedVolumes.Count -gt 0) { $fixedVolumes -join ", " } else { "C:" }

    $dumpPresent = (Test-Path "$env:SystemRoot\MEMORY.DMP") -or ((Get-ChildItem "$env:SystemRoot\Minidump" -ErrorAction SilentlyContinue | Measure-Object).Count -gt 0)

    # Calculate Overall Health Score (0 - 100)
    $score = 100
    if (-not $bitLocker.Available -or $bitLocker.Tone -ne "Ok") { $score -= 10 }
    if ($defenderInfo.RTPTone -ne "Ok") { $score -= 25 }
    if ($defenderInfo.CFATone -eq "Fail") { $score -= 10 }
    elseif ($defenderInfo.CFATone -eq "Warn") { $score -= 5 }
    $badDrives = @($drives | Where-Object { $_.Tone -ne "Ok" }).Count
    if ($badDrives -gt 0) { $score -= (25 * $badDrives) }
    if ($unquotedList.Count -gt 0) { $score -= [math]::Min(20, ($unquotedList.Count * 5)) }
    if (($critCount + $errCount) -gt 0) { $score -= [math]::Min(15, (($critCount * 5) + ($errCount * 2))) }
    if ($score -lt 0) { $score = 0 }

    $healthTone = if ($score -ge 85) { "Ok" } elseif ($score -ge 65) { "Warn" } else { "Fail" }

    $Sync.ScanResult = [PSCustomObject]@{
        ScanTimestamp    = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        ComputerName     = $computerName
        OSCaption        = $osCaption
        OSShort          = $osShort
        OSDisplayVersion = $osDisplayVer
        OSBuildFull      = $osBuildFull
        OSArch           = $osArch
        Uptime           = $uptimeStr
        PSEdition        = "$($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"
        HealthScore      = $score
        HealthTone       = $healthTone
        BitLocker        = $bitLocker
        Defender         = $defenderInfo
        Drives           = $drives
        UnquotedPaths    = $unquotedList
        Events           = $eventsList
        CriticalCount    = $critCount
        ErrorCount       = $errCount
        WarningCount     = $warnCount
        Readiness        = [PSCustomObject]@{
            WindowsOldExists  = $winOldExists
            WindowsOldCreated = $winOldCreated
            PackageManagers   = $pkgSummary
            FixedVolumes      = $volSummary
            DumpsDetected     = $dumpPresent
        }
    }

    Write-SyncLog "Audit scan complete. Health Score: $score/100 | Unquoted Paths: $($unquotedList.Count) | 24h Crit/Err: $($critCount + $errCount)" "OK"
}

function Invoke-RepairAction {
    param([int]$Id)

    $status = "Completed"
    $summary = "Completed"

    $Sync.RepairEventQueue.Enqueue([PSCustomObject]@{
        Id      = $Id
        Status  = "Running"
        Message = "Executing..."
        Time    = (Get-Date).ToString("HH:mm:ss")
    })

    try {
        switch ($Id) {
            1 {
                Write-SyncLog "[1/12] Safely resetting Windows Update Cache..." "RUN"
                Stop-Service -Name wuauserv, bits, cryptsvc, appidsvc -Force -ErrorAction SilentlyContinue

                $legacyBackups = @(
                    "$env:SystemRoot\SoftwareDistribution.bak",
                    "$env:SystemRoot\SoftwareDistribution.old",
                    "$env:SystemRoot\System32\catroot2.bak",
                    "$env:SystemRoot\System32\catroot2.old"
                )
                foreach ($backup in $legacyBackups) {
                    if (Test-Path -LiteralPath $backup) {
                        Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
                if (Test-Path -LiteralPath "$env:SystemRoot\SoftwareDistribution") {
                    Rename-Item -LiteralPath "$env:SystemRoot\SoftwareDistribution" -NewName "SoftwareDistribution.bak" -Force -ErrorAction SilentlyContinue
                }
                if (Test-Path -LiteralPath "$env:SystemRoot\System32\catroot2") {
                    Rename-Item -LiteralPath "$env:SystemRoot\System32\catroot2" -NewName "catroot2.bak" -Force -ErrorAction SilentlyContinue
                }
                Start-Service -Name wuauserv, bits, cryptsvc, appidsvc -ErrorAction SilentlyContinue
                $summary = "SoftwareDistribution & catroot2 reset; services restarted."
                Write-SyncLog "[+] Windows Update cache cleanly reset." "OK"
            }
            2 {
                Write-SyncLog "[2/12] Cleaning Temp Directories, Recycle Bin & Resetting Network Stack..." "RUN"
                $tempFolders = @($env:TEMP, "$env:SystemRoot\Temp", "$env:LocalAppData\Temp") | Select-Object -Unique
                foreach ($folder in $tempFolders) {
                    if ($folder -and (Test-Path -LiteralPath $folder)) {
                        Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
                Clear-DnsClientCache -ErrorAction SilentlyContinue
                netsh interface ip delete arpcache 2>&1 | Out-Null
                nbtstat -R 2>&1 | Out-Null
                Clear-RecycleBin -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
                $summary = "Temp directories, Recycle Bin, DNS, ARP & NetBIOS cleared."
                Write-SyncLog "[+] Temp files, Recycle Bin, and network caches cleared." "OK"
            }
            3 {
                Write-SyncLog "[3/12] Clearing Delivery Optimization Cache..." "RUN"
                Stop-Service -Name dosvc -Force -ErrorAction SilentlyContinue
                $doCacheDir = "$env:SystemRoot\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"
                if (Test-Path -LiteralPath $doCacheDir) {
                    Get-ChildItem -LiteralPath $doCacheDir -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                }
                Start-Service -Name dosvc -ErrorAction SilentlyContinue
                $summary = "Delivery Optimization cache purged & dosvc restarted."
                Write-SyncLog "[+] Delivery Optimization cache cleared." "OK"
            }
            4 {
                Write-SyncLog "[4/12] Purging Package Manager Caches..." "RUN"
                $purged = @()
                $uniGetCache = "$env:LocalAppData\UniGetUI"
                if (Test-Path -LiteralPath $uniGetCache) {
                    Remove-Item -Path "$uniGetCache\*.log" -Force -ErrorAction SilentlyContinue
                    if (Test-Path -LiteralPath "$uniGetCache\CachedData") {
                        Remove-Item -Path "$uniGetCache\CachedData\*" -Recurse -Force -ErrorAction SilentlyContinue
                    }
                    $purged += "UniGetUI"
                }
                $wingetCache = "$env:LocalAppData\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\cache"
                if (Test-Path -LiteralPath $wingetCache) {
                    Remove-Item -Path "$wingetCache\*" -Recurse -Force -ErrorAction SilentlyContinue
                    $purged += "winget"
                }
                if (Get-Command choco -ErrorAction SilentlyContinue) {
                    choco cache remove --limit-output 2>&1 | Out-Null
                    $purged += "choco"
                }
                if (Get-Command npm -ErrorAction SilentlyContinue) {
                    npm cache clean --force --silent 2>&1 | Out-Null
                    $purged += "npm"
                }
                if (Get-Command pip -ErrorAction SilentlyContinue) {
                    pip cache purge 2>&1 | Out-Null
                    $purged += "pip"
                }
                if ($purged.Count -gt 0) {
                    $summary = "Purged: $($purged -join ', ')"
                    Write-SyncLog "[+] Package manager caches purged ($($purged -join ', '))." "OK"
                } else {
                    $status = "Skipped"
                    $summary = "No supported package manager caches found."
                    Write-SyncLog "[+] No package manager caches detected. Skipped." "INFO"
                }
            }
            5 {
                Write-SyncLog "[5/12] Purging Memory Dumps, WER & CBS Logs..." "RUN"
                @("$env:SystemRoot\Minidump\*", "$env:SystemRoot\MEMORY.DMP", "$env:ProgramData\Microsoft\Windows\WER\*", "$env:SystemRoot\Logs\CBS\*.log") | ForEach-Object {
                    if (Test-Path $_) {
                        Remove-Item -Path $_ -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
                $summary = "Crash dumps, WER reports & CBS logs purged."
                Write-SyncLog "[+] Crash dumps and error reports purged." "OK"
            }
            6 {
                Write-SyncLog "[6/12] Purging Windows Prefetch Cache..." "RUN"
                if (Test-Path "$env:SystemRoot\Prefetch\*") {
                    Remove-Item -Path "$env:SystemRoot\Prefetch\*" -Recurse -Force -ErrorAction SilentlyContinue
                    $summary = "Prefetch cache cleared."
                    Write-SyncLog "[+] Prefetch cache purged." "OK"
                } else {
                    $status = "Skipped"
                    $summary = "Prefetch directory already empty."
                    Write-SyncLog "[+] Prefetch directory already empty." "INFO"
                }
            }
            7 {
                Write-SyncLog "[7/12] Resetting Font, Icon, and Thumbnail Caches..." "RUN"
                Stop-Service -Name FontCache -Force -ErrorAction SilentlyContinue
                Remove-Item -Path "$env:WinDir\ServiceProfiles\LocalService\AppData\Local\FontCache\*" -Recurse -Force -ErrorAction SilentlyContinue
                Remove-Item -Path "$env:LocalAppData\GDIPFONTCACHEV1.DAT" -Force -ErrorAction SilentlyContinue
                Remove-Item -Path "$env:LocalAppData\Microsoft\Windows\Explorer\thumbcache_*.db" -Force -ErrorAction SilentlyContinue
                Remove-Item -Path "$env:LocalAppData\Microsoft\Windows\Explorer\iconcache_*.db" -Force -ErrorAction SilentlyContinue
                Start-Service -Name FontCache -ErrorAction SilentlyContinue
                $summary = "Font, Icon & Thumbnail caches reset; FontCache restarted."
                Write-SyncLog "[+] Font, Icon, and Thumbnail caches reset." "OK"
            }
            8 {
                Write-SyncLog "[8/12] Flushing Windows Event Viewer Logs..." "RUN"
                $cleared = 0
                Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount -gt 0 } | ForEach-Object {
                    wevtutil.exe cl "$($_.LogName)" 2>$null
                    if ($LASTEXITCODE -eq 0) { $cleared++ }
                }
                $summary = "Flushed $cleared populated Event Viewer log(s)."
                Write-SyncLog "[+] Flushed $cleared populated event logs." "OK"
            }
            9 {
                Write-SyncLog "[9/12] Checking Windows.old via official Disk Cleanup..." "RUN"
                $winOldPath = Join-Path $env:SystemDrive "Windows.old"
                if (-not (Test-Path -LiteralPath $winOldPath)) {
                    $status = "Skipped"
                    $summary = "No C:\Windows.old folder found."
                    Write-SyncLog "[+] No Windows.old folder found. Skipping." "INFO"
                } else {
                    $vcRoot      = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"
                    $prevInstKey = Join-Path $vcRoot "Previous Installations"
                    $flagName    = "StateFlags0777"

                    if (-not (Test-Path -LiteralPath $prevInstKey)) {
                        throw "Official VolumeCaches 'Previous Installations' handler not registered on this system."
                    }

                    Get-ChildItem -Path $vcRoot -ErrorAction SilentlyContinue | ForEach-Object {
                        Remove-ItemProperty -Path $_.PSPath -Name $flagName -ErrorAction SilentlyContinue
                    }

                    try {
                        New-ItemProperty -Path $prevInstKey -Name $flagName -Value 2 -PropertyType DWord -Force | Out-Null
                        Write-SyncLog "    Launching official cleanmgr.exe /sagerun:777 (Previous Installations)..." "INFO"
                        $proc = Start-Process -FilePath "$env:SystemRoot\System32\cleanmgr.exe" -ArgumentList "/sagerun:777" -PassThru -WindowStyle Hidden
                        $finished = $proc.WaitForExit(600000)
                        if (-not $finished) {
                            throw "cleanmgr.exe timed out after 10 minutes."
                        }
                    } finally {
                        Remove-ItemProperty -Path $prevInstKey -Name $flagName -ErrorAction SilentlyContinue
                    }

                    if (Test-Path -LiteralPath $winOldPath) {
                        $status = "Warning"
                        $summary = "cleanmgr completed; residual locked files may clear on reboot."
                        Write-SyncLog "[!] cleanmgr.exe finished, but C:\Windows.old still has residual items (may clear on reboot)." "WARN"
                    } else {
                        $summary = "Windows.old officially removed via cleanmgr.exe."
                        Write-SyncLog "[+] Windows.old officially removed via Disk Cleanup (Previous Installations)." "OK"
                    }
                }
            }
            10 {
                Write-SyncLog "[10/12] Purging oldest Volume Shadow Copy on C:..." "RUN"
                $vssOut = (& vssadmin.exe delete shadows /for=C: /oldest /quiet 2>&1) | Out-String
                if ($LASTEXITCODE -eq 0) {
                    $summary = "Oldest shadow copy on C: purged."
                    Write-SyncLog "[+] Oldest volume shadow copy on C: cleared." "OK"
                } elseif ($vssOut -match 'No items found|not found') {
                    $status = "Skipped"
                    $summary = "No shadow copies present on C:."
                    Write-SyncLog "[+] No Volume Shadow Copies found on C:. Skipping." "INFO"
                } else {
                    $status = "Warning"
                    $summary = "vssadmin exited with code $LASTEXITCODE."
                    Write-SyncLog "[!] vssadmin returned code $LASTEXITCODE : $($vssOut.Trim())" "WARN"
                }
            }
            11 {
                Write-SyncLog "[11/12] Optimizing all Fixed Drives (TRIM / Defrag)..." "RUN"
                $vols = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter })
                $doneVols = @()
                foreach ($v in $vols) {
                    Write-SyncLog "    Optimizing drive $($v.DriveLetter):..." "INFO"
                    Optimize-Volume -DriveLetter $v.DriveLetter -ReTrim -Defrag -Verbose:$false -ErrorAction SilentlyContinue
                    $doneVols += "$($v.DriveLetter):"
                }
                $summary = "Optimized: $($doneVols -join ', ')"
                Write-SyncLog "[+] Fixed drives optimized ($($doneVols -join ', '))." "OK"
            }
            12 {
                Write-SyncLog "[12/12] Updating Microsoft Defender signatures & refreshing telemetry..." "RUN"
                Update-MpSignature -ErrorAction Stop
                $mpStat = Get-MpComputerStatus -ErrorAction Stop
                $mpPref = Get-MpPreference -ErrorAction SilentlyContinue
                if ($Sync.ScanResult) {
                    $Sync.ScanResult.Defender.RTPLabel     = if ($mpStat.RealTimeProtectionEnabled) { "Active" } else { "Disabled" }
                    $Sync.ScanResult.Defender.RTPTone      = if ($mpStat.RealTimeProtectionEnabled) { "Ok" } else { "Fail" }
                    $Sync.ScanResult.Defender.SignatureAge = "$($mpStat.AntivirusSignatureAge) day(s)"
                    $Sync.ScanResult.Defender.QuickScanAge = if ($mpStat.QuickScanAge -gt 3650) { "Never / Unknown" } else { "$($mpStat.QuickScanAge) day(s) ago" }
                    if ($mpPref) {
                        switch ($mpPref.EnableControlledFolderAccess) {
                            1 { $Sync.ScanResult.Defender.CFALabel = "Enabled";    $Sync.ScanResult.Defender.CFATone = "Ok" }
                            2 { $Sync.ScanResult.Defender.CFALabel = "Audit Mode"; $Sync.ScanResult.Defender.CFATone = "Warn" }
                            default { $Sync.ScanResult.Defender.CFALabel = "Disabled"; $Sync.ScanResult.Defender.CFATone = "Fail" }
                        }
                    }
                }
                $summary = "Signatures updated (Age: $($mpStat.AntivirusSignatureAge)d)."
                Write-SyncLog "[+] Defender signatures updated & status refreshed." "OK"
            }
        }
    } catch {
        $status = "Failed"
        $summary = $_.Exception.Message
        Write-SyncLog "[!] Repair #$Id failed: $($_.Exception.Message)" "ERR"
    }

    $Sync.RepairEventQueue.Enqueue([PSCustomObject]@{
        Id      = $Id
        Status  = $status
        Message = $summary
        Time    = (Get-Date).ToString("HH:mm:ss")
    })
}
'@

# =======================================================================
# 7. FLUENT WPF XAML DEFINITION (DYNAMIC OS LABELS)
# =======================================================================
[xml]$FluentXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Windows Security Audit &amp; System Repair Studio"
        Width="1280" Height="820" MinWidth="1040" MinHeight="680"
        WindowStartupLocation="CenterScreen"
        Background="#0B0F17" Foreground="#F1F5F9"
        FontFamily="Segoe UI Variable, Segoe UI"
        UseLayoutRounding="True" SnapsToDevicePixels="True">

    <Window.Resources>
        <SolidColorBrush x:Key="BgBase" Color="#0B0F17"/>
        <SolidColorBrush x:Key="BgRail" Color="#101622"/>
        <SolidColorBrush x:Key="BgCard" Color="#171F2E"/>
        <SolidColorBrush x:Key="BgCardHover" Color="#1C2638"/>
        <SolidColorBrush x:Key="BorderSubtle" Color="#243044"/>
        <SolidColorBrush x:Key="TextPrimary" Color="#F1F5F9"/>
        <SolidColorBrush x:Key="TextSecondary" Color="#94A3B8"/>
        <SolidColorBrush x:Key="AccentBlue" Color="#0078D4"/>
        <SolidColorBrush x:Key="AccentCyan" Color="#38BDF8"/>

        <Style x:Key="FluentPrimaryBtn" TargetType="Button">
            <Setter Property="Background" Value="#0078D4"/>
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Padding" Value="16,9"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}" CornerRadius="7" Padding="{TemplateBinding Padding}" BorderThickness="1" BorderBrush="#1A8AE0">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#1486DE"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#0066B5"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="Bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="FluentSecondaryBtn" TargetType="Button">
            <Setter Property="Background" Value="#1C2536"/>
            <Setter Property="Foreground" Value="#E2E8F0"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="Padding" Value="14,8"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}" CornerRadius="7" Padding="{TemplateBinding Padding}" BorderThickness="1" BorderBrush="#2C3B52">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#253147"/>
                                <Setter TargetName="Bd" Property="BorderBrush" Value="#3C506E"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#161E2C"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="Bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="FluentCautionBtn" TargetType="Button">
            <Setter Property="Background" Value="#33250B"/>
            <Setter Property="Foreground" Value="#FBBF24"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="Padding" Value="14,8"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}" CornerRadius="7" Padding="{TemplateBinding Padding}" BorderThickness="1" BorderBrush="#573E10">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#46330F"/>
                                <Setter TargetName="Bd" Property="BorderBrush" Value="#7A5717"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#291E08"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="Bd" Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="FluentNavBtn" TargetType="RadioButton">
            <Setter Property="Foreground" Value="#94A3B8"/>
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="FontSize" Value="13.5"/>
            <Setter Property="FontWeight" Value="Medium"/>
            <Setter Property="Margin" Value="10,2"/>
            <Setter Property="Height" Value="42"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="RadioButton">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}" CornerRadius="7" Padding="12,0">
                            <Grid>
                                <Grid.ColumnDefinitions>
                                    <ColumnDefinition Width="4"/>
                                    <ColumnDefinition Width="*"/>
                                </Grid.ColumnDefinitions>
                                <Border x:Name="Indicator" Grid.Column="0" Width="3" Height="18" CornerRadius="2" Background="#38BDF8" Visibility="Collapsed" HorizontalAlignment="Left" VerticalAlignment="Center"/>
                                <ContentPresenter Grid.Column="1" Margin="8,0,0,0" VerticalAlignment="Center"/>
                            </Grid>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#1A2233"/>
                                <Setter Property="Foreground" Value="#F1F5F9"/>
                            </Trigger>
                            <Trigger Property="IsChecked" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#1D283A"/>
                                <Setter TargetName="Indicator" Property="Visibility" Value="Visible"/>
                                <Setter Property="Foreground" Value="#FFFFFF"/>
                                <Setter Property="FontWeight" Value="SemiBold"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="FilterPillBtn" TargetType="RadioButton">
            <Setter Property="Foreground" Value="#94A3B8"/>
            <Setter Property="Background" Value="#171F2E"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="12,6"/>
            <Setter Property="Margin" Value="0,0,8,0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="RadioButton">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="#243044" BorderThickness="1" CornerRadius="14" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#1E293B"/>
                            </Trigger>
                            <Trigger Property="IsChecked" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#102A43"/>
                                <Setter TargetName="Bd" Property="BorderBrush" Value="#38BDF8"/>
                                <Setter Property="Foreground" Value="#38BDF8"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="FluentProgressBar" TargetType="ProgressBar">
            <Setter Property="Height" Value="7"/>
            <Setter Property="Background" Value="#1E293B"/>
            <Setter Property="Foreground" Value="#38BDF8"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ProgressBar">
                        <Grid>
                            <Border x:Name="PART_Track" Background="{TemplateBinding Background}" CornerRadius="3.5"/>
                            <Border x:Name="PART_Indicator" HorizontalAlignment="Left" Background="{TemplateBinding Foreground}" CornerRadius="3.5"/>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style TargetType="ScrollBar">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Width" Value="8"/>
            <Setter Property="MinWidth" Value="8"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ScrollBar">
                        <Grid Background="Transparent">
                            <Track x:Name="PART_Track" IsDirectionReversed="True">
                                <Track.Thumb>
                                    <Thumb>
                                        <Thumb.Template>
                                            <ControlTemplate TargetType="Thumb">
                                                <Border Background="#2D3A4F" CornerRadius="4" Margin="1"/>
                                            </ControlTemplate>
                                        </Thumb.Template>
                                    </Thumb>
                                </Track.Thumb>
                            </Track>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="FluentDataGrid" TargetType="DataGrid">
            <Setter Property="Background" Value="#131A26"/>
            <Setter Property="Foreground" Value="#E2E8F0"/>
            <Setter Property="BorderBrush" Value="#243044"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="RowBackground" Value="#151D2B"/>
            <Setter Property="AlternatingRowBackground" Value="#182232"/>
            <Setter Property="HorizontalGridLinesBrush" Value="#222E42"/>
            <Setter Property="VerticalGridLinesBrush" Value="Transparent"/>
            <Setter Property="GridLinesVisibility" Value="Horizontal"/>
            <Setter Property="HeadersVisibility" Value="Column"/>
            <Setter Property="CanUserAddRows" Value="False"/>
            <Setter Property="CanUserDeleteRows" Value="False"/>
            <Setter Property="IsReadOnly" Value="True"/>
            <Setter Property="AutoGenerateColumns" Value="False"/>
            <Setter Property="SelectionMode" Value="Single"/>
            <Setter Property="RowHeaderWidth" Value="0"/>
            <Setter Property="FontSize" Value="12.5"/>
        </Style>

        <Style TargetType="DataGridColumnHeader">
            <Setter Property="Background" Value="#101622"/>
            <Setter Property="Foreground" Value="#94A3B8"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="11.5"/>
            <Setter Property="Padding" Value="12,10"/>
            <Setter Property="BorderBrush" Value="#243044"/>
            <Setter Property="BorderThickness" Value="0,0,0,1"/>
        </Style>

        <Style TargetType="DataGridCell">
            <Setter Property="Padding" Value="12,8"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="DataGridCell">
                        <Border Padding="{TemplateBinding Padding}" Background="{TemplateBinding Background}">
                            <ContentPresenter VerticalAlignment="Center"/>
                        </Border>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
            <Style.Triggers>
                <Trigger Property="IsSelected" Value="True">
                    <Setter Property="Background" Value="#1D2D44"/>
                    <Setter Property="Foreground" Value="#FFFFFF"/>
                </Trigger>
            </Style.Triggers>
        </Style>
    </Window.Resources>

    <Grid>
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="248"/>
            <ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>

        <!-- LEFT FLUENT NAVIGATION RAIL -->
        <Border Grid.Column="0" Background="#101622" BorderBrush="#1E293B" BorderThickness="0,0,1,0">
            <Grid>
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                    <RowDefinition Height="Auto"/>
                </Grid.RowDefinitions>

                <Border Grid.Row="0" Padding="18,20,18,16">
                    <StackPanel>
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                            </Grid.ColumnDefinitions>
                            <Border Width="38" Height="38" CornerRadius="9" Background="#102A43" BorderBrush="#1E4976" BorderThickness="1">
                                <Path Data="M12,2 L4,5.5 V11.5 C4,16.8 7.4,21.6 12,23 C16.6,21.6 20,16.8 20,11.5 V5.5 L12,2 Z M10.5,15.5 L7.5,12.5 L8.9,11.1 L10.5,12.7 L15.1,8.1 L16.5,9.5 L10.5,15.5 Z"
                                      Fill="#38BDF8" Stretch="Uniform" Width="20" Height="20"/>
                            </Border>
                            <StackPanel Grid.Column="1" Margin="12,0,0,0" VerticalAlignment="Center">
                                <TextBlock x:Name="TxtBrandTitle" Text="Windows Security" FontSize="14.5" FontWeight="Bold" Foreground="#FFFFFF" TextTrimming="CharacterEllipsis"/>
                                <TextBlock Text="&amp; Repair Studio" FontSize="12.5" Foreground="#38BDF8" FontWeight="SemiBold"/>
                            </StackPanel>
                        </Grid>

                        <StackPanel Orientation="Horizontal" Margin="0,14,0,0">
                            <Border Background="#0D2E26" BorderBrush="#154D3E" BorderThickness="1" CornerRadius="10" Padding="8,2" Margin="0,0,6,0">
                                <TextBlock Text="ADMIN ELEVATED" FontSize="10" FontWeight="Bold" Foreground="#34D399"/>
                            </Border>
                            <Border Background="#1A2233" BorderBrush="#2C3B52" BorderThickness="1" CornerRadius="10" Padding="8,2">
                                <TextBlock x:Name="TxtPsBadge" Text="PS" FontSize="10" FontWeight="Bold" Foreground="#94A3B8"/>
                            </Border>
                        </StackPanel>
                    </StackPanel>
                </Border>

                <StackPanel Grid.Row="1" Margin="0,4,0,0">
                    <TextBlock Text="DIAGNOSTICS" FontSize="10.5" FontWeight="Bold" Foreground="#64748B" Margin="22,6,0,6"/>
                    <RadioButton x:Name="NavOverview" Style="{StaticResource FluentNavBtn}" IsChecked="True">
                        <StackPanel Orientation="Horizontal">
                            <Path Data="M3,13 H11 V3 H3 V13 Z M3,21 H11 V15 H3 V21 Z M13,21 H21 V11 H13 V21 Z M13,3 V9 H21 V3 H13 Z" Fill="#38BDF8" Width="15" Height="15" Stretch="Uniform" Margin="0,0,10,0"/>
                            <TextBlock Text="Overview &amp; Audit" VerticalAlignment="Center"/>
                        </StackPanel>
                    </RadioButton>
                    <RadioButton x:Name="NavEvents" Style="{StaticResource FluentNavBtn}">
                        <StackPanel Orientation="Horizontal">
                            <Path Data="M12,2 C6.48,2 2,6.48 2,12 C2,17.52 6.48,22 12,22 C17.52,22 22,17.52 22,12 C22,6.48 17.52,2 12,2 Z M13,17 H11 V15 H13 V17 Z M13,13 H11 V7 H13 V13 Z" Fill="#F59E0B" Width="15" Height="15" Stretch="Uniform" Margin="0,0,10,0"/>
                            <TextBlock Text="Event Logs (24h)" VerticalAlignment="Center"/>
                        </StackPanel>
                    </RadioButton>

                    <TextBlock Text="REMEDIATION" FontSize="10.5" FontWeight="Bold" Foreground="#64748B" Margin="22,18,0,6"/>
                    <RadioButton x:Name="NavRepairs" Style="{StaticResource FluentNavBtn}">
                        <StackPanel Orientation="Horizontal">
                            <Path Data="M22.7,19 L13.6,9.9 C14.5,7.6 14,4.9 12.1,3 C10.1,1 7.1,0.6 4.7,1.7 L9,6 L6,9 L1.6,4.7 C0.4,7.1 0.9,10.1 2.9,12.1 C4.8,14 7.5,14.5 9.8,13.6 L18.9,22.7 C19.3,23.1 19.9,23.1 20.3,22.7 L22.6,20.4 C23.1,20 23.1,19.3 22.7,19 Z" Fill="#10B981" Width="15" Height="15" Stretch="Uniform" Margin="0,0,10,0"/>
                            <TextBlock Text="System Repairs (12)" VerticalAlignment="Center"/>
                        </StackPanel>
                    </RadioButton>
                    <RadioButton x:Name="NavConsole" Style="{StaticResource FluentNavBtn}">
                        <StackPanel Orientation="Horizontal">
                            <Path Data="M20,4 H4 C2.89,4 2,4.89 2,6 V18 C2,19.11 2.89,20 4,20 H20 C21.11,20 22,19.11 22,18 V6 C22,4.89 21.11,4 20,4 Z M7.5,15.5 L6.09,14.09 L9.17,11 L6.09,7.91 L7.5,6.5 L12,11 L7.5,15.5 Z M18,16 H12 V14 H18 V16 Z" Fill="#94A3B8" Width="15" Height="15" Stretch="Uniform" Margin="0,0,10,0"/>
                            <TextBlock Text="Execution Console" VerticalAlignment="Center"/>
                        </StackPanel>
                    </RadioButton>
                </StackPanel>

                <Border Grid.Row="2" BorderBrush="#1E293B" BorderThickness="0,1,0,0" Padding="16,14">
                    <StackPanel>
                        <TextBlock x:Name="TxtHostFooter" Text="Host: Loading..." FontSize="11.5" Foreground="#CBD5E1" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                        <TextBlock x:Name="TxtOsFooter" Text="Detecting OS..." FontSize="11" Foreground="#94A3B8" Margin="0,2,0,2" TextTrimming="CharacterEllipsis"/>
                        <TextBlock x:Name="TxtOsBuildFooter" Text="" FontSize="10.5" Foreground="#64748B" Margin="0,0,0,12" TextTrimming="CharacterEllipsis"/>
                        <Button x:Name="BtnRescanSide" Style="{StaticResource FluentSecondaryBtn}" Content="Rescan Audit Only"/>
                    </StackPanel>
                </Border>
            </Grid>
        </Border>

        <!-- MAIN WORKSPACE -->
        <Grid Grid.Column="1">
            <Grid.RowDefinitions>
                <RowDefinition Height="74"/>
                <RowDefinition Height="*"/>
            </Grid.RowDefinitions>

            <Border Grid.Row="0" Background="#0E141F" BorderBrush="#1E293B" BorderThickness="0,0,0,1" Padding="26,0">
                <Grid>
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="Auto"/>
                    </Grid.ColumnDefinitions>

                    <StackPanel VerticalAlignment="Center">
                        <TextBlock x:Name="TxtPageTitle" Text="Security &amp; System Health Overview" FontSize="20" FontWeight="SemiBold" Foreground="#FFFFFF"/>
                        <TextBlock x:Name="TxtPageSubtitle" Text="Non-destructive Phase 1 audit — no repairs executed on startup." FontSize="12.5" Foreground="#94A3B8" Margin="0,2,0,0"/>
                    </StackPanel>

                    <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                        <Border x:Name="StatusPillBorder" Background="#102A43" BorderBrush="#1E4976" BorderThickness="1" CornerRadius="14" Padding="12,5" Margin="0,0,12,0" VerticalAlignment="Center">
                            <TextBlock x:Name="TxtGlobalStatus" Text="Scanning system..." FontSize="12" FontWeight="SemiBold" Foreground="#38BDF8"/>
                        </Border>
                        <Button x:Name="BtnTopRunAll" Style="{StaticResource FluentPrimaryBtn}" Content="Run All 12 Repairs"/>
                    </StackPanel>
                </Grid>
            </Border>

            <!-- VIEW 1: OVERVIEW & AUDIT -->
            <ScrollViewer x:Name="ViewOverview" Grid.Row="1" VerticalScrollBarVisibility="Auto" Padding="26,22">
                <StackPanel>

                    <Border Background="#131A26" BorderBrush="#243044" BorderThickness="1" CornerRadius="12" Padding="22,18" Margin="0,0,0,18">
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <StackPanel VerticalAlignment="Center" Margin="0,0,24,0">
                                <StackPanel Orientation="Horizontal">
                                    <TextBlock Text="System Posture Score" FontSize="14" FontWeight="SemiBold" Foreground="#FFFFFF"/>
                                    <Border x:Name="HeroBadge" Background="#102A43" BorderBrush="#1E4976" BorderThickness="1" CornerRadius="10" Padding="9,2" Margin="10,0,0,0">
                                        <TextBlock x:Name="TxtHeroBadge" Text="AUDITING" FontSize="10.5" FontWeight="Bold" Foreground="#38BDF8"/>
                                    </Border>
                                </StackPanel>
                                <TextBlock x:Name="TxtHeroSummary" Text="Running read-only security, SMART disk, LPE service path, and event log checks..." FontSize="12.5" Foreground="#94A3B8" Margin="0,6,0,12" TextWrapping="Wrap"/>
                                <ProgressBar x:Name="PbHealthScore" Style="{StaticResource FluentProgressBar}" Maximum="100" Value="0"/>
                            </StackPanel>

                            <Border Grid.Column="1" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="10" Padding="22,12" MinWidth="135">
                                <StackPanel HorizontalAlignment="Center">
                                    <TextBlock x:Name="TxtHealthScoreNum" Text="--" FontSize="30" FontWeight="Bold" Foreground="#38BDF8" HorizontalAlignment="Center"/>
                                    <TextBlock Text="OUT OF 100" FontSize="10" FontWeight="Bold" Foreground="#64748B" HorizontalAlignment="Center"/>
                                </StackPanel>
                            </Border>
                        </Grid>
                    </Border>

                    <!-- 4 KPI Cards -->
                    <Grid Margin="0,0,0,18">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="14"/>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="14"/>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="14"/>
                            <ColumnDefinition Width="*"/>
                        </Grid.ColumnDefinitions>

                        <Border Grid.Column="0" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="18,16">
                            <StackPanel>
                                <TextBlock Text="BITLOCKER (C:)" FontSize="11" FontWeight="Bold" Foreground="#64748B"/>
                                <TextBlock x:Name="TxtKpiBitLocker" Text="--" FontSize="18" FontWeight="Bold" Foreground="#F1F5F9" Margin="0,6,0,4"/>
                                <TextBlock x:Name="TxtKpiBitLockerSub" Text="Checking..." FontSize="12" Foreground="#94A3B8" TextTrimming="CharacterEllipsis"/>
                            </StackPanel>
                        </Border>

                        <Border Grid.Column="2" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="18,16">
                            <StackPanel>
                                <TextBlock Text="DEFENDER &amp; CFA" FontSize="11" FontWeight="Bold" Foreground="#64748B"/>
                                <TextBlock x:Name="TxtKpiDefender" Text="--" FontSize="18" FontWeight="Bold" Foreground="#F1F5F9" Margin="0,6,0,4"/>
                                <TextBlock x:Name="TxtKpiDefenderSub" Text="Checking..." FontSize="12" Foreground="#94A3B8" TextTrimming="CharacterEllipsis"/>
                            </StackPanel>
                        </Border>

                        <Border Grid.Column="4" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="18,16">
                            <StackPanel>
                                <TextBlock Text="LPE SERVICE PATHS" FontSize="11" FontWeight="Bold" Foreground="#64748B"/>
                                <TextBlock x:Name="TxtKpiUnquoted" Text="--" FontSize="18" FontWeight="Bold" Foreground="#F1F5F9" Margin="0,6,0,4"/>
                                <TextBlock x:Name="TxtKpiUnquotedSub" Text="Checking..." FontSize="12" Foreground="#94A3B8" TextTrimming="CharacterEllipsis"/>
                            </StackPanel>
                        </Border>

                        <Border Grid.Column="6" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="18,16">
                            <StackPanel>
                                <TextBlock Text="24H CRIT / ERRORS" FontSize="11" FontWeight="Bold" Foreground="#64748B"/>
                                <TextBlock x:Name="TxtKpiEvents" Text="--" FontSize="18" FontWeight="Bold" Foreground="#F1F5F9" Margin="0,6,0,4"/>
                                <TextBlock x:Name="TxtKpiEventsSub" Text="Checking..." FontSize="12" Foreground="#94A3B8" TextTrimming="CharacterEllipsis"/>
                            </StackPanel>
                        </Border>
                    </Grid>

                    <Grid Margin="0,0,0,18">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="16"/>
                            <ColumnDefinition Width="*"/>
                        </Grid.ColumnDefinitions>

                        <Border Grid.Column="0" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="20,18">
                            <StackPanel>
                                <TextBlock Text="Security Controls &amp; Ransomware Protection" FontSize="14.5" FontWeight="SemiBold" Foreground="#38BDF8" Margin="0,0,0,14"/>

                                <Grid Margin="0,0,0,10">
                                    <TextBlock Text="BitLocker Volume Status (C:)" FontSize="12.5" Foreground="#CBD5E1" VerticalAlignment="Center"/>
                                    <Border x:Name="PillBitLocker" HorizontalAlignment="Right" Background="#102A43" BorderBrush="#1E4976" BorderThickness="1" CornerRadius="10" Padding="10,3">
                                        <TextBlock x:Name="TxtPillBitLocker" Text="..." FontSize="11.5" FontWeight="SemiBold" Foreground="#38BDF8"/>
                                    </Border>
                                </Grid>

                                <Grid Margin="0,0,0,10">
                                    <TextBlock Text="Controlled Folder Access" FontSize="12.5" Foreground="#CBD5E1" VerticalAlignment="Center"/>
                                    <Border x:Name="PillCFA" HorizontalAlignment="Right" Background="#102A43" BorderBrush="#1E4976" BorderThickness="1" CornerRadius="10" Padding="10,3">
                                        <TextBlock x:Name="TxtPillCFA" Text="..." FontSize="11.5" FontWeight="SemiBold" Foreground="#38BDF8"/>
                                    </Border>
                                </Grid>

                                <Grid Margin="0,0,0,10">
                                    <TextBlock Text="Defender Real-Time Protection" FontSize="12.5" Foreground="#CBD5E1" VerticalAlignment="Center"/>
                                    <Border x:Name="PillRTP" HorizontalAlignment="Right" Background="#102A43" BorderBrush="#1E4976" BorderThickness="1" CornerRadius="10" Padding="10,3">
                                        <TextBlock x:Name="TxtPillRTP" Text="..." FontSize="11.5" FontWeight="SemiBold" Foreground="#38BDF8"/>
                                    </Border>
                                </Grid>

                                <Border Height="1" Background="#243044" Margin="0,6,0,12"/>

                                <Grid Margin="0,0,0,6">
                                    <TextBlock Text="Antivirus Signature Age" FontSize="12.5" Foreground="#94A3B8"/>
                                    <TextBlock x:Name="TxtSigAge" Text="--" FontSize="12.5" FontWeight="SemiBold" Foreground="#F1F5F9" HorizontalAlignment="Right"/>
                                </Grid>
                                <Grid>
                                    <TextBlock Text="Last Quick Scan" FontSize="12.5" Foreground="#94A3B8"/>
                                    <TextBlock x:Name="TxtQuickScanAge" Text="--" FontSize="12.5" FontWeight="SemiBold" Foreground="#F1F5F9" HorizontalAlignment="Right"/>
                                </Grid>
                            </StackPanel>
                        </Border>

                        <Border Grid.Column="2" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="20,18">
                            <StackPanel>
                                <TextBlock Text="Physical Storage Health (SMART)" FontSize="14.5" FontWeight="SemiBold" Foreground="#38BDF8" Margin="0,0,0,14"/>
                                <StackPanel x:Name="PanelDrivesList"/>
                            </StackPanel>
                        </Border>
                    </Grid>

                    <Border Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="20,18" Margin="0,0,0,18">
                        <StackPanel>
                            <Grid Margin="0,0,0,12">
                                <TextBlock Text="Unquoted Service Paths (Privilege Escalation Audit)" FontSize="14.5" FontWeight="SemiBold" Foreground="#38BDF8" VerticalAlignment="Center"/>
                                <Border x:Name="PillUnquoted" HorizontalAlignment="Right" Background="#102A43" BorderBrush="#1E4976" BorderThickness="1" CornerRadius="10" Padding="10,3">
                                    <TextBlock x:Name="TxtPillUnquoted" Text="Scanning..." FontSize="11.5" FontWeight="SemiBold" Foreground="#38BDF8"/>
                                </Border>
                            </Grid>
                            <StackPanel x:Name="PanelUnquotedList"/>
                        </StackPanel>
                    </Border>

                    <Border Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="20,18">
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <StackPanel>
                                <TextBlock Text="Repair Readiness Preview (No Changes Applied Yet)" FontSize="14.5" FontWeight="SemiBold" Foreground="#38BDF8" Margin="0,0,0,10"/>
                                <TextBlock x:Name="TxtReadinessSummary" Text="Checking Windows.old, package managers, and fixed volumes..." FontSize="12.5" Foreground="#CBD5E1" TextWrapping="Wrap"/>
                            </StackPanel>
                            <Button x:Name="BtnGoToRepairs" Grid.Column="1" Style="{StaticResource FluentPrimaryBtn}" Content="Open System Repairs" VerticalAlignment="Center" Margin="18,0,0,0"/>
                        </Grid>
                    </Border>

                </StackPanel>
            </ScrollViewer>

            <!-- VIEW 2: EVENT LOGS (24H) -->
            <Grid x:Name="ViewEvents" Grid.Row="1" Visibility="Collapsed" Margin="26,22">
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                </Grid.RowDefinitions>

                <Border Grid.Row="0" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="18,14" Margin="0,0,0,14">
                    <Grid>
                        <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                            <RadioButton x:Name="FilterAllEvents" Style="{StaticResource FilterPillBtn}" Content="All (0)" IsChecked="True"/>
                            <RadioButton x:Name="FilterCritErr" Style="{StaticResource FilterPillBtn}" Content="Critical &amp; Errors (0)"/>
                            <RadioButton x:Name="FilterWarnings" Style="{StaticResource FilterPillBtn}" Content="Warnings (0)"/>
                        </StackPanel>
                        <TextBlock x:Name="TxtEventsHint" Text="Harvested safely before any repair flushes logs." FontSize="12" Foreground="#94A3B8" HorizontalAlignment="Right" VerticalAlignment="Center"/>
                    </Grid>
                </Border>

                <DataGrid x:Name="GridEvents" Grid.Row="1" Style="{StaticResource FluentDataGrid}">
                    <DataGrid.Columns>
                        <DataGridTextColumn Header="Time" Binding="{Binding TimeCreated}" Width="148"/>
                        <DataGridTextColumn Header="Level" Binding="{Binding Level}" Width="84"/>
                        <DataGridTextColumn Header="Log" Binding="{Binding LogName}" Width="96"/>
                        <DataGridTextColumn Header="Source" Binding="{Binding Source}" Width="190"/>
                        <DataGridTextColumn Header="ID" Binding="{Binding EventId}" Width="66"/>
                        <DataGridTextColumn Header="Message" Binding="{Binding Message}" Width="*"/>
                    </DataGrid.Columns>
                </DataGrid>
            </Grid>

            <!-- VIEW 3: SYSTEM REPAIRS (ALL 12 MODULES) -->
            <Grid x:Name="ViewRepairs" Grid.Row="1" Visibility="Collapsed" Margin="26,22">
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                    <RowDefinition Height="Auto"/>
                </Grid.RowDefinitions>

                <Border Grid.Row="0" Background="#131A26" BorderBrush="#243044" BorderThickness="1" CornerRadius="12" Padding="20,16" Margin="0,0,0,14">
                    <Grid>
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                        </Grid.ColumnDefinitions>

                        <StackPanel Margin="0,0,20,0" VerticalAlignment="Center">
                            <Grid Margin="0,0,0,8">
                                <TextBlock Text="Remediation &amp; Maintenance Queue" FontSize="14.5" FontWeight="SemiBold" Foreground="#FFFFFF"/>
                                <TextBlock x:Name="TxtRepairCounter" Text="0 / 12 Executed" FontSize="12.5" FontWeight="SemiBold" Foreground="#38BDF8" HorizontalAlignment="Right"/>
                            </Grid>
                            <ProgressBar x:Name="PbRepairProgress" Style="{StaticResource FluentProgressBar}" Maximum="12" Value="0"/>
                        </StackPanel>

                        <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                            <Button x:Name="BtnRunAllRepairs" Style="{StaticResource FluentPrimaryBtn}" Content="Run All 12 Repairs" Margin="0,0,10,0"/>
                            <Button x:Name="BtnViewConsoleQuick" Style="{StaticResource FluentSecondaryBtn}" Content="Full Console"/>
                        </StackPanel>
                    </Grid>
                </Border>

                <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto">
                    <StackPanel x:Name="PanelRepairCards" Margin="0,0,6,0"/>
                </ScrollViewer>

                <Border Grid.Row="2" Background="#0D121B" BorderBrush="#243044" BorderThickness="1" CornerRadius="9" Padding="14,10" Margin="0,12,0,0">
                    <Grid>
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="Auto"/>
                            <ColumnDefinition Width="*"/>
                        </Grid.ColumnDefinitions>
                        <TextBlock Text="LATEST:" FontSize="11" FontWeight="Bold" Foreground="#38BDF8" Margin="0,0,10,0" VerticalAlignment="Center"/>
                        <TextBlock x:Name="TxtMiniLog" Grid.Column="1" Text="Ready. Run all repairs at once or click Run on any individual module." FontFamily="Cascadia Mono, Consolas" FontSize="12" Foreground="#CBD5E1" TextTrimming="CharacterEllipsis" VerticalAlignment="Center"/>
                    </Grid>
                </Border>
            </Grid>

            <!-- VIEW 4: EXECUTION CONSOLE -->
            <Grid x:Name="ViewConsole" Grid.Row="1" Visibility="Collapsed" Margin="26,22">
                <Grid.RowDefinitions>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                </Grid.RowDefinitions>

                <Border Grid.Row="0" Background="#171F2E" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="18,12" Margin="0,0,0,14">
                    <Grid>
                        <TextBlock Text="Real-Time Execution Transcript" FontSize="14" FontWeight="SemiBold" Foreground="#FFFFFF" VerticalAlignment="Center"/>
                        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                            <Button x:Name="BtnCopyConsole" Style="{StaticResource FluentSecondaryBtn}" Content="Copy Log" Margin="0,0,8,0"/>
                            <Button x:Name="BtnClearConsole" Style="{StaticResource FluentSecondaryBtn}" Content="Clear"/>
                        </StackPanel>
                    </Grid>
                </Border>

                <Border Grid.Row="1" Background="#0D121B" BorderBrush="#243044" BorderThickness="1" CornerRadius="11" Padding="14">
                    <TextBox x:Name="TxtConsoleOutput"
                             Background="Transparent" Foreground="#CBD5E1"
                             BorderThickness="0" IsReadOnly="True"
                             FontFamily="Cascadia Mono, Consolas" FontSize="12.5"
                             TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
                             AcceptsReturn="True"/>
                </Border>
            </Grid>
        </Grid>

        <!-- FLUENT MODAL CONFIRMATION OVERLAY -->
        <Grid x:Name="ModalOverlay" Grid.ColumnSpan="2" Background="#B306090F" Visibility="Collapsed">
            <Border Background="#171F2E" BorderBrush="#2C3B52" BorderThickness="1" CornerRadius="14"
                    Width="490" Padding="26,24" HorizontalAlignment="Center" VerticalAlignment="Center">
                <StackPanel>
                    <StackPanel Orientation="Horizontal" Margin="0,0,0,12">
                        <Border Background="#33250B" BorderBrush="#573E10" BorderThickness="1" CornerRadius="8" Width="34" Height="34" Margin="0,0,12,0">
                            <Path Data="M1,21 H23 L12,2 L1,21 Z M13,18 H11 V16 H13 V18 Z M13,14 H11 V10 H13 V14 Z" Fill="#FBBF24" Stretch="Uniform" Width="17" Height="17"/>
                        </Border>
                        <TextBlock x:Name="TxtModalTitle" Text="Confirm Action" FontSize="17" FontWeight="SemiBold" Foreground="#FFFFFF" VerticalAlignment="Center"/>
                    </StackPanel>

                    <TextBlock x:Name="TxtModalBody" Text="Are you sure?" FontSize="13" Foreground="#CBD5E1" TextWrapping="Wrap" LineHeight="20" Margin="0,0,0,22"/>

                    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                        <Button x:Name="BtnModalCancel" Style="{StaticResource FluentSecondaryBtn}" Content="Cancel" Width="96" Margin="0,0,10,0"/>
                        <Button x:Name="BtnModalConfirm" Style="{StaticResource FluentPrimaryBtn}" Content="Proceed" MinWidth="120"/>
                    </StackPanel>
                </StackPanel>
            </Border>
        </Grid>
    </Grid>
</Window>
'@

# =======================================================================
# 8. INSTANTIATE WINDOW & RESOLVE CONTROLS
# =======================================================================
$Reader = New-Object System.Xml.XmlNodeReader $FluentXaml
$Window = [Windows.Markup.XamlReader]::Load($Reader)

$Window.Add_SourceInitialized({
    try {
        $hwnd = (New-Object System.Windows.Interop.WindowInteropHelper($Window)).Handle
        [FluentWinHelper]::ApplyDarkTitleBar($hwnd)
    } catch { }
})

$UI = @{}
$ControlNames = @(
    "TxtBrandTitle", "TxtPsBadge", "NavOverview", "NavEvents", "NavRepairs", "NavConsole",
    "TxtHostFooter", "TxtOsFooter", "TxtOsBuildFooter", "BtnRescanSide",
    "TxtPageTitle", "TxtPageSubtitle", "StatusPillBorder", "TxtGlobalStatus", "BtnTopRunAll",
    "ViewOverview", "ViewEvents", "ViewRepairs", "ViewConsole",
    "HeroBadge", "TxtHeroBadge", "TxtHeroSummary", "PbHealthScore", "TxtHealthScoreNum",
    "TxtKpiBitLocker", "TxtKpiBitLockerSub", "TxtKpiDefender", "TxtKpiDefenderSub",
    "TxtKpiUnquoted", "TxtKpiUnquotedSub", "TxtKpiEvents", "TxtKpiEventsSub",
    "PillBitLocker", "TxtPillBitLocker", "PillCFA", "TxtPillCFA", "PillRTP", "TxtPillRTP",
    "TxtSigAge", "TxtQuickScanAge", "PanelDrivesList", "PillUnquoted", "TxtPillUnquoted",
    "PanelUnquotedList", "TxtReadinessSummary", "BtnGoToRepairs",
    "FilterAllEvents", "FilterCritErr", "FilterWarnings", "TxtEventsHint", "GridEvents",
    "TxtRepairCounter", "PbRepairProgress", "BtnRunAllRepairs", "BtnViewConsoleQuick",
    "PanelRepairCards", "TxtMiniLog", "BtnCopyConsole", "BtnClearConsole",
    "TxtConsoleOutput", "ModalOverlay", "TxtModalTitle", "TxtModalBody", "BtnModalCancel", "BtnModalConfirm"
)
foreach ($name in $ControlNames) {
    $UI[$name] = $Window.FindName($name)
}

$UI.TxtPsBadge.Text    = "$($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
$UI.TxtHostFooter.Text = "Host: $env:COMPUTERNAME"

# =======================================================================
# 9. UI HELPER FUNCTIONS
# =======================================================================
$Script:BrushConv = New-Object System.Windows.Media.BrushConverter

function Set-PillAppearance {
    param(
        [System.Windows.Controls.Border]$Border,
        [System.Windows.Controls.TextBlock]$TextBlock,
        [string]$Text,
        [string]$Tone
    )
    $TextBlock.Text = $Text
    switch ($Tone) {
        { $_ -in @("Ok", "Success", "Completed") } {
            $Border.Background    = $Script:BrushConv.ConvertFromString("#0D2E26")
            $Border.BorderBrush   = $Script:BrushConv.ConvertFromString("#154D3E")
            $TextBlock.Foreground = $Script:BrushConv.ConvertFromString("#34D399")
        }
        { $_ -in @("Warn", "Warning") } {
            $Border.Background    = $Script:BrushConv.ConvertFromString("#33250B")
            $Border.BorderBrush   = $Script:BrushConv.ConvertFromString("#573E10")
            $TextBlock.Foreground = $Script:BrushConv.ConvertFromString("#FBBF24")
        }
        { $_ -in @("Fail", "Failed") } {
            $Border.Background    = $Script:BrushConv.ConvertFromString("#351419")
            $Border.BorderBrush   = $Script:BrushConv.ConvertFromString("#5E2028")
            $TextBlock.Foreground = $Script:BrushConv.ConvertFromString("#F87171")
        }
        { $_ -in @("Running", "Info") } {
            $Border.Background    = $Script:BrushConv.ConvertFromString("#102A43")
            $Border.BorderBrush   = $Script:BrushConv.ConvertFromString("#1E4976")
            $TextBlock.Foreground = $Script:BrushConv.ConvertFromString("#38BDF8")
        }
        default {
            $Border.Background    = $Script:BrushConv.ConvertFromString("#1A2233")
            $Border.BorderBrush   = $Script:BrushConv.ConvertFromString("#2C3B52")
            $TextBlock.Foreground = $Script:BrushConv.ConvertFromString("#94A3B8")
        }
    }
}

$Script:RepairCardUI = @{}
foreach ($item in $Script:RepairCatalog) {
    $cardBorder = New-Object System.Windows.Controls.Border
    $cardBorder.Background      = $Script:BrushConv.ConvertFromString("#171F2E")
    $cardBorder.BorderBrush     = $Script:BrushConv.ConvertFromString("#243044")
    $cardBorder.BorderThickness = New-Object System.Windows.Thickness(1)
    $cardBorder.CornerRadius    = New-Object System.Windows.CornerRadius(10)
    $cardBorder.Padding         = New-Object System.Windows.Thickness(18, 14, 18, 14)
    $cardBorder.Margin          = New-Object System.Windows.Thickness(0, 0, 0, 10)

    $grid = New-Object System.Windows.Controls.Grid
    $col0 = New-Object System.Windows.Controls.ColumnDefinition
    $col0.Width = New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star)
    $col1 = New-Object System.Windows.Controls.ColumnDefinition
    $col1.Width = [System.Windows.GridLength]::Auto
    $grid.ColumnDefinitions.Add($col0)
    $grid.ColumnDefinitions.Add($col1)

    $leftStack = New-Object System.Windows.Controls.StackPanel
    $leftStack.Margin = New-Object System.Windows.Thickness(0, 0, 18, 0)

    $titleRow = New-Object System.Windows.Controls.StackPanel
    $titleRow.Orientation = [System.Windows.Controls.Orientation]::Horizontal

    $numBadge = New-Object System.Windows.Controls.Border
    $numBadge.Background      = $Script:BrushConv.ConvertFromString("#102A43")
    $numBadge.BorderBrush     = $Script:BrushConv.ConvertFromString("#1E4976")
    $numBadge.BorderThickness = New-Object System.Windows.Thickness(1)
    $numBadge.CornerRadius    = New-Object System.Windows.CornerRadius(6)
    $numBadge.Padding         = New-Object System.Windows.Thickness(7, 2, 7, 2)
    $numBadge.Margin          = New-Object System.Windows.Thickness(0, 0, 10, 0)
    $numTxt = New-Object System.Windows.Controls.TextBlock
    $numTxt.Text       = ("{0:D2}" -f $item.Id)
    $numTxt.FontSize   = 11
    $numTxt.FontWeight = [System.Windows.FontWeights]::Bold
    $numTxt.Foreground = $Script:BrushConv.ConvertFromString("#38BDF8")
    $numBadge.Child    = $numTxt

    $titleTxt = New-Object System.Windows.Controls.TextBlock
    $titleTxt.Text              = $item.Title
    $titleTxt.FontSize          = 14
    $titleTxt.FontWeight        = [System.Windows.FontWeights]::SemiBold
    $titleTxt.Foreground        = $Script:BrushConv.ConvertFromString("#FFFFFF")
    $titleTxt.VerticalAlignment = [System.Windows.VerticalAlignment]::Center

    $catPill = New-Object System.Windows.Controls.Border
    $catPill.CornerRadius      = New-Object System.Windows.CornerRadius(10)
    $catPill.BorderThickness   = New-Object System.Windows.Thickness(1)
    $catPill.Padding           = New-Object System.Windows.Thickness(8, 2, 8, 2)
    $catPill.Margin            = New-Object System.Windows.Thickness(10, 0, 0, 0)
    $catPill.VerticalAlignment = [System.Windows.VerticalAlignment]::Center
    $catTxt = New-Object System.Windows.Controls.TextBlock
    $catTxt.FontSize   = 10.5
    $catTxt.FontWeight = [System.Windows.FontWeights]::SemiBold
    $catPill.Child = $catTxt
    Set-PillAppearance -Border $catPill -TextBlock $catTxt -Text $item.Badge -Tone $item.BadgeTone

    $titleRow.Children.Add($numBadge) | Out-Null
    $titleRow.Children.Add($titleTxt) | Out-Null
    $titleRow.Children.Add($catPill)  | Out-Null

    $descTxt = New-Object System.Windows.Controls.TextBlock
    $descTxt.Text         = $item.Description
    $descTxt.FontSize     = 12.2
    $descTxt.Foreground   = $Script:BrushConv.ConvertFromString("#94A3B8")
    $descTxt.TextWrapping = [System.Windows.TextWrapping]::Wrap
    $descTxt.Margin       = New-Object System.Windows.Thickness(0, 6, 0, 4)

    $resultTxt = New-Object System.Windows.Controls.TextBlock
    $resultTxt.Text       = "Ready — not executed yet"
    $resultTxt.FontSize   = 11.5
    $resultTxt.Foreground = $Script:BrushConv.ConvertFromString("#64748B")

    $leftStack.Children.Add($titleRow)  | Out-Null
    $leftStack.Children.Add($descTxt)   | Out-Null
    $leftStack.Children.Add($resultTxt) | Out-Null

    $rightStack = New-Object System.Windows.Controls.StackPanel
    $rightStack.Orientation       = [System.Windows.Controls.Orientation]::Horizontal
    $rightStack.VerticalAlignment = [System.Windows.VerticalAlignment]::Center

    $statusPill = New-Object System.Windows.Controls.Border
    $statusPill.CornerRadius      = New-Object System.Windows.CornerRadius(12)
    $statusPill.BorderThickness   = New-Object System.Windows.Thickness(1)
    $statusPill.Padding           = New-Object System.Windows.Thickness(10, 4, 10, 4)
    $statusPill.Margin            = New-Object System.Windows.Thickness(0, 0, 12, 0)
    $statusPill.VerticalAlignment = [System.Windows.VerticalAlignment]::Center
    $statusTxt = New-Object System.Windows.Controls.TextBlock
    $statusTxt.FontSize   = 11.5
    $statusTxt.FontWeight = [System.Windows.FontWeights]::SemiBold
    $statusPill.Child     = $statusTxt
    Set-PillAppearance -Border $statusPill -TextBlock $statusTxt -Text "Pending" -Tone "Neutral"

    $runBtn = New-Object System.Windows.Controls.Button
    $runBtn.Content  = "Run"
    $runBtn.MinWidth = 82
    $runBtn.Tag      = $item.Id
    if ($item.Caution) {
        $runBtn.Style = $Window.Resources["FluentCautionBtn"]
    } else {
        $runBtn.Style = $Window.Resources["FluentSecondaryBtn"]
    }

    $rightStack.Children.Add($statusPill) | Out-Null
    $rightStack.Children.Add($runBtn)     | Out-Null

    [System.Windows.Controls.Grid]::SetColumn($leftStack, 0)
    [System.Windows.Controls.Grid]::SetColumn($rightStack, 1)
    $grid.Children.Add($leftStack)  | Out-Null
    $grid.Children.Add($rightStack) | Out-Null
    $cardBorder.Child = $grid

    $UI.PanelRepairCards.Children.Add($cardBorder) | Out-Null

    $Script:RepairCardUI[$item.Id] = [PSCustomObject]@{
        CardBorder   = $cardBorder
        StatusBorder = $statusPill
        StatusText   = $statusTxt
        ResultText   = $resultTxt
        RunButton    = $runBtn
    }
}

# =======================================================================
# 10. MODAL DIALOG & VIEW NAVIGATION HELPERS
# =======================================================================
$Script:PendingModalAction = $null

function Show-FluentConfirm {
    param(
        [string]$Title,
        [string]$Body,
        [string]$ConfirmText = "Proceed",
        [scriptblock]$OnConfirm
    )
    $UI.TxtModalTitle.Text      = $Title
    $UI.TxtModalBody.Text       = $Body
    $UI.BtnModalConfirm.Content = $ConfirmText
    $Script:PendingModalAction  = $OnConfirm
    $UI.ModalOverlay.Visibility = [System.Windows.Visibility]::Visible
}

$UI.BtnModalCancel.Add_Click({
    $Script:PendingModalAction = $null
    $UI.ModalOverlay.Visibility = [System.Windows.Visibility]::Collapsed
})

$UI.BtnModalConfirm.Add_Click({
    $action = $Script:PendingModalAction
    $Script:PendingModalAction = $null
    $UI.ModalOverlay.Visibility = [System.Windows.Visibility]::Collapsed
    if ($action) { & $action }
})

function Switch-ActiveView {
    param([string]$ViewName)

    $UI.ViewOverview.Visibility = [System.Windows.Visibility]::Collapsed
    $UI.ViewEvents.Visibility   = [System.Windows.Visibility]::Collapsed
    $UI.ViewRepairs.Visibility  = [System.Windows.Visibility]::Collapsed
    $UI.ViewConsole.Visibility  = [System.Windows.Visibility]::Collapsed

    switch ($ViewName) {
        "Overview" {
            $UI.ViewOverview.Visibility = [System.Windows.Visibility]::Visible
            $UI.TxtPageTitle.Text       = "Security & System Health Overview"
            $UI.TxtPageSubtitle.Text    = "Non-destructive Phase 1 audit — no repairs executed automatically."
        }
        "Events" {
            $UI.ViewEvents.Visibility = [System.Windows.Visibility]::Visible
            $UI.TxtPageTitle.Text     = "Windows Event Logs (Last 24 Hours)"
            $UI.TxtPageSubtitle.Text  = "Critical, Error, and Warning entries from System & Application logs."
        }
        "Repairs" {
            $UI.ViewRepairs.Visibility = [System.Windows.Visibility]::Visible
            $UI.TxtPageTitle.Text      = "System Repair & Recovery Modules"
            $UI.TxtPageSubtitle.Text   = "Run all 12 repairs sequentially or trigger individual modules manually."
        }
        "Console" {
            $UI.ViewConsole.Visibility = [System.Windows.Visibility]::Visible
            $UI.TxtPageTitle.Text      = "Execution Console & Transcript"
            $UI.TxtPageSubtitle.Text   = "Live diagnostic & remediation output stream."
        }
    }
}

$UI.NavOverview.Add_Checked({ Switch-ActiveView "Overview" })
$UI.NavEvents.Add_Checked({   Switch-ActiveView "Events" })
$UI.NavRepairs.Add_Checked({  Switch-ActiveView "Repairs" })
$UI.NavConsole.Add_Checked({  Switch-ActiveView "Console" })
$UI.BtnGoToRepairs.Add_Click({ $UI.NavRepairs.IsChecked = $true })
$UI.BtnViewConsoleQuick.Add_Click({ $UI.NavConsole.IsChecked = $true })

function Set-UiBusyState {
    param([bool]$Busy, [string]$StatusText = "Ready", [string]$Tone = "Ok")
    $Script:Sync.IsBusy = $Busy
    $UI.BtnTopRunAll.IsEnabled     = -not $Busy
    $UI.BtnRunAllRepairs.IsEnabled = -not $Busy
    $UI.BtnRescanSide.IsEnabled    = -not $Busy
    foreach ($kv in $Script:RepairCardUI.GetEnumerator()) {
        $kv.Value.RunButton.IsEnabled = -not $Busy
    }
    Set-PillAppearance -Border $UI.StatusPillBorder -TextBlock $UI.TxtGlobalStatus -Text $StatusText -Tone $Tone
}

# =======================================================================
# 11. RENDER SCAN RESULTS INTO FLUENT DASHBOARD
# =======================================================================
function Apply-EventFilter {
    $data = $Script:Sync.ScanResult
    if (-not $data) { return }

    if ($UI.FilterCritErr.IsChecked) {
        $UI.GridEvents.ItemsSource = @($data.Events | Where-Object { $_.LevelNum -in @(1, 2) })
    } elseif ($UI.FilterWarnings.IsChecked) {
        $UI.GridEvents.ItemsSource = @($data.Events | Where-Object { $_.LevelNum -eq 3 })
    } else {
        $UI.GridEvents.ItemsSource = @($data.Events)
    }
}

$UI.FilterAllEvents.Add_Checked({ Apply-EventFilter })
$UI.FilterCritErr.Add_Checked({   Apply-EventFilter })
$UI.FilterWarnings.Add_Checked({  Apply-EventFilter })

function Update-AuditDashboard {
    $data = $Script:Sync.ScanResult
    if (-not $data) { return }

    # Dynamic OS Branding & Footer
    $brandVer = if ($data.OSShort -match 'Windows\s+(?:Server\s+\d+|\d+)') { $Matches[0] } else { "Windows" }
    $UI.TxtBrandTitle.Text = "$brandVer Security"
    $Window.Title          = "$($data.OSShort) — Security Audit & System Repair Studio"

    $verPart = if ($data.OSDisplayVersion) { " $($data.OSDisplayVersion)" } else { "" }
    $UI.TxtOsFooter.Text      = "$($data.OSShort)$verPart"
    $UI.TxtOsBuildFooter.Text = "Build $($data.OSBuildFull)  •  Up: $($data.Uptime)"

    $UI.PbHealthScore.Value    = $data.HealthScore
    $UI.TxtHealthScoreNum.Text = "$($data.HealthScore)"
    switch ($data.HealthTone) {
        "Ok" {
            $UI.PbHealthScore.Foreground     = $Script:BrushConv.ConvertFromString("#10B981")
            $UI.TxtHealthScoreNum.Foreground = $Script:BrushConv.ConvertFromString("#34D399")
            Set-PillAppearance -Border $UI.HeroBadge -TextBlock $UI.TxtHeroBadge -Text "HEALTHY" -Tone "Ok"
        }
        "Warn" {
            $UI.PbHealthScore.Foreground     = $Script:BrushConv.ConvertFromString("#F59E0B")
            $UI.TxtHealthScoreNum.Foreground = $Script:BrushConv.ConvertFromString("#FBBF24")
            Set-PillAppearance -Border $UI.HeroBadge -TextBlock $UI.TxtHeroBadge -Text "ATTENTION" -Tone "Warn"
        }
        default {
            $UI.PbHealthScore.Foreground     = $Script:BrushConv.ConvertFromString("#EF4444")
            $UI.TxtHealthScoreNum.Foreground = $Script:BrushConv.ConvertFromString("#F87171")
            Set-PillAppearance -Border $UI.HeroBadge -TextBlock $UI.TxtHeroBadge -Text "ACTION NEEDED" -Tone "Fail"
        }
    }
    $archPart = if ($data.OSArch) { ", $($data.OSArch)" } else { "" }
    $UI.TxtHeroSummary.Text = "$($data.OSShort)$verPart (Build $($data.OSBuildFull)$archPart) on $($data.ComputerName)  •  Scanned $($data.ScanTimestamp). Read-only audit complete."

    $UI.TxtKpiBitLocker.Text       = if ($data.BitLocker.Available) { "$($data.BitLocker.EncryptionPercentage)%" } else { "Unavailable" }
    $UI.TxtKpiBitLocker.Foreground = $Script:BrushConv.ConvertFromString($(if ($data.BitLocker.Tone -eq 'Ok') { "#34D399" } else { "#FBBF24" }))
    $UI.TxtKpiBitLockerSub.Text    = $data.BitLocker.Detail

    $UI.TxtKpiDefender.Text       = $data.Defender.RTPLabel
    $UI.TxtKpiDefender.Foreground = $Script:BrushConv.ConvertFromString($(if ($data.Defender.RTPTone -eq 'Ok') { "#34D399" } elseif ($data.Defender.RTPTone -eq 'Warn') { "#FBBF24" } else { "#F87171" }))
    $UI.TxtKpiDefenderSub.Text    = "CFA: $($data.Defender.CFALabel) | Sig: $($data.Defender.SignatureAge)"

    $uCount = $data.UnquotedPaths.Count
    $UI.TxtKpiUnquoted.Text       = "$uCount Flagged"
    $UI.TxtKpiUnquoted.Foreground = $Script:BrushConv.ConvertFromString($(if ($uCount -eq 0) { "#34D399" } else { "#F87171" }))
    $UI.TxtKpiUnquotedSub.Text    = if ($uCount -eq 0) { "No third-party LPE paths found" } else { "Review unquoted paths below" }

    $ceCount = $data.CriticalCount + $data.ErrorCount
    $UI.TxtKpiEvents.Text       = "$ceCount Issues"
    $UI.TxtKpiEvents.Foreground = $Script:BrushConv.ConvertFromString($(if ($ceCount -eq 0) { "#34D399" } elseif ($ceCount -le 5) { "#FBBF24" } else { "#F87171" }))
    $UI.TxtKpiEventsSub.Text    = "Crit: $($data.CriticalCount) | Err: $($data.ErrorCount) | Warn: $($data.WarningCount)"

    Set-PillAppearance -Border $UI.PillBitLocker -TextBlock $UI.TxtPillBitLocker -Text $data.BitLocker.VolumeStatus -Tone $data.BitLocker.Tone
    Set-PillAppearance -Border $UI.PillCFA       -TextBlock $UI.TxtPillCFA       -Text $data.Defender.CFALabel      -Tone $data.Defender.CFATone
    Set-PillAppearance -Border $UI.PillRTP       -TextBlock $UI.TxtPillRTP       -Text $data.Defender.RTPLabel      -Tone $data.Defender.RTPTone
    $UI.TxtSigAge.Text       = $data.Defender.SignatureAge
    $UI.TxtQuickScanAge.Text = $data.Defender.QuickScanAge

    $UI.PanelDrivesList.Children.Clear()
    if ($data.Drives.Count -eq 0) {
        $emptyD = New-Object System.Windows.Controls.TextBlock
        $emptyD.Text       = "No physical disk data returned."
        $emptyD.Foreground = $Script:BrushConv.ConvertFromString("#94A3B8")
        $UI.PanelDrivesList.Children.Add($emptyD) | Out-Null
    } else {
        foreach ($d in $data.Drives) {
            $rowBorder = New-Object System.Windows.Controls.Border
            $rowBorder.Background      = $Script:BrushConv.ConvertFromString("#121824")
            $rowBorder.BorderBrush     = $Script:BrushConv.ConvertFromString("#222E42")
            $rowBorder.BorderThickness = New-Object System.Windows.Thickness(1)
            $rowBorder.CornerRadius    = New-Object System.Windows.CornerRadius(8)
            $rowBorder.Padding         = New-Object System.Windows.Thickness(12, 9, 12, 9)
            $rowBorder.Margin          = New-Object System.Windows.Thickness(0, 0, 0, 8)

            $rowGrid = New-Object System.Windows.Controls.Grid
            $left = New-Object System.Windows.Controls.StackPanel
            $mTxt = New-Object System.Windows.Controls.TextBlock
            $mTxt.Text       = "$($d.Model)"
            $mTxt.FontSize   = 12.5
            $mTxt.FontWeight = [System.Windows.FontWeights]::SemiBold
            $mTxt.Foreground = $Script:BrushConv.ConvertFromString("#F1F5F9")
            $sTxt = New-Object System.Windows.Controls.TextBlock
            $sTxt.Text       = "Disk #$($d.DeviceId)  •  $($d.MediaType) ($($d.BusType))  •  $($d.SizeGB)"
            $sTxt.FontSize   = 11.5
            $sTxt.Foreground = $Script:BrushConv.ConvertFromString("#94A3B8")
            $left.Children.Add($mTxt) | Out-Null
            $left.Children.Add($sTxt) | Out-Null

            $hp = New-Object System.Windows.Controls.Border
            $hp.HorizontalAlignment = [System.Windows.HorizontalAlignment]::Right
            $hp.VerticalAlignment   = [System.Windows.VerticalAlignment]::Center
            $hp.CornerRadius        = New-Object System.Windows.CornerRadius(10)
            $hp.BorderThickness     = New-Object System.Windows.Thickness(1)
            $hp.Padding             = New-Object System.Windows.Thickness(10, 3, 10, 3)
            $ht = New-Object System.Windows.Controls.TextBlock
            $ht.FontSize   = 11
            $ht.FontWeight = [System.Windows.FontWeights]::SemiBold
            $hp.Child = $ht
            Set-PillAppearance -Border $hp -TextBlock $ht -Text $d.Health -Tone $d.Tone

            $rowGrid.Children.Add($left) | Out-Null
            $rowGrid.Children.Add($hp)   | Out-Null
            $rowBorder.Child = $rowGrid
            $UI.PanelDrivesList.Children.Add($rowBorder) | Out-Null
        }
    }

    $UI.PanelUnquotedList.Children.Clear()
    if ($uCount -eq 0) {
        Set-PillAppearance -Border $UI.PillUnquoted -TextBlock $UI.TxtPillUnquoted -Text "0 Flagged (Clean)" -Tone "Ok"
        $okBox = New-Object System.Windows.Controls.Border
        $okBox.Background      = $Script:BrushConv.ConvertFromString("#0D2E26")
        $okBox.BorderBrush     = $Script:BrushConv.ConvertFromString("#154D3E")
        $okBox.BorderThickness = New-Object System.Windows.Thickness(1)
        $okBox.CornerRadius    = New-Object System.Windows.CornerRadius(8)
        $okBox.Padding         = New-Object System.Windows.Thickness(14, 10, 14, 10)
        $okTxt = New-Object System.Windows.Controls.TextBlock
        $okTxt.Text       = "No vulnerable third-party unquoted service paths detected."
        $okTxt.FontSize   = 12.5
        $okTxt.Foreground = $Script:BrushConv.ConvertFromString("#34D399")
        $okBox.Child      = $okTxt
        $UI.PanelUnquotedList.Children.Add($okBox) | Out-Null
    } else {
        Set-PillAppearance -Border $UI.PillUnquoted -TextBlock $UI.TxtPillUnquoted -Text "$uCount Vulnerable" -Tone "Fail"
        foreach ($u in $data.UnquotedPaths) {
            $uBox = New-Object System.Windows.Controls.Border
            $uBox.Background      = $Script:BrushConv.ConvertFromString("#1E1418")
            $uBox.BorderBrush     = $Script:BrushConv.ConvertFromString("#5E2028")
            $uBox.BorderThickness = New-Object System.Windows.Thickness(1)
            $uBox.CornerRadius    = New-Object System.Windows.CornerRadius(8)
            $uBox.Padding         = New-Object System.Windows.Thickness(12, 9, 12, 9)
            $uBox.Margin          = New-Object System.Windows.Thickness(0, 0, 0, 8)
            $uStack = New-Object System.Windows.Controls.StackPanel
            $uHead = New-Object System.Windows.Controls.TextBlock
            $uHead.Text       = "$($u.DisplayName) [$($u.Name)] — $($u.State) ($($u.StartMode))"
            $uHead.FontSize   = 12.5
            $uHead.FontWeight = [System.Windows.FontWeights]::SemiBold
            $uHead.Foreground = $Script:BrushConv.ConvertFromString("#F87171")
            $uPath = New-Object System.Windows.Controls.TextBlock
            $uPath.Text         = $u.PathName
            $uPath.FontFamily   = New-Object System.Windows.Media.FontFamily("Cascadia Mono, Consolas")
            $uPath.FontSize     = 11.5
            $uPath.Foreground   = $Script:BrushConv.ConvertFromString("#E2E8F0")
            $uPath.TextWrapping = [System.Windows.TextWrapping]::Wrap
            $uPath.Margin       = New-Object System.Windows.Thickness(0, 3, 0, 0)
            $uStack.Children.Add($uHead) | Out-Null
            $uStack.Children.Add($uPath) | Out-Null
            $uBox.Child = $uStack
            $UI.PanelUnquotedList.Children.Add($uBox) | Out-Null
        }
    }

    $winOldMsg = if ($data.Readiness.WindowsOldExists) {
        "Detected (Created $($data.Readiness.WindowsOldCreated) — official cleanmgr removal available in Repair #9)"
    } else {
        "Not Present (Clean)"
    }
    $dumpMsg = if ($data.Readiness.DumpsDetected) { "Dump files detected" } else { "None detected" }
    $UI.TxtReadinessSummary.Text = "Windows.old: $winOldMsg  |  Package Managers: $($data.Readiness.PackageManagers)  |  Fixed Volumes: $($data.Readiness.FixedVolumes)  |  Crash Dumps: $dumpMsg"

    if ($Script:Sync.RepairStateMap[9].Status -eq "Pending") {
        $Script:RepairCardUI[9].ResultText.Text = if ($data.Readiness.WindowsOldExists) {
            "C:\Windows.old detected (Created $($data.Readiness.WindowsOldCreated)) — ready for official cleanmgr cleanup"
        } else {
            "C:\Windows.old not present on this system"
        }
    }

    $UI.FilterAllEvents.Content = "All ($($data.Events.Count))"
    $UI.FilterCritErr.Content   = "Critical & Errors ($ceCount)"
    $UI.FilterWarnings.Content  = "Warnings ($($data.WarningCount))"
    Apply-EventFilter
}

# =======================================================================
# 12. BACKGROUND RUNSPACE ENGINE + DISPATCHER TIMER
# =======================================================================
$Script:ActivePowerShell = $null
$Script:ActiveRunspace   = $null

function Start-BackgroundJob {
    param(
        [string]$TaskName,
        [string]$ScriptBody
    )

    if ($Script:Sync.IsBusy) { return }

    $Script:Sync.ActiveTaskName = $TaskName
    $Script:Sync.LastError      = $null
    Set-UiBusyState -Busy $true -StatusText $TaskName -Tone "Running"

    $rs = [runspacefactory]::CreateRunspace()
    $rs.ApartmentState = [System.Threading.ApartmentState]::STA
    $rs.ThreadOptions  = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
    $rs.Open()
    $rs.SessionStateProxy.SetVariable("Sync", $Script:Sync)

    $ps = [PowerShell]::Create()
    $ps.Runspace = $rs
    $fullScript = $Script:WorkerFunctions + "`n" + $ScriptBody
    $null = $ps.AddScript($fullScript)

    $Script:ActiveRunspace   = $rs
    $Script:ActivePowerShell = $ps
    $Script:AsyncHandle      = $ps.BeginInvoke()
}

$Script:PollTimer = New-Object System.Windows.Threading.DispatcherTimer
$Script:PollTimer.Interval = [TimeSpan]::FromMilliseconds(90)
$Script:PollTimer.Add_Tick({
    $logEntry = $null
    $appended = $false
    while ($Script:Sync.LogQueue.TryDequeue([ref]$logEntry)) {
        $line = "[$($logEntry.Time)] [$($logEntry.Level)] $($logEntry.Message)"
        $UI.TxtConsoleOutput.AppendText($line + "`r`n")
        $UI.TxtMiniLog.Text = $line
        $appended = $true
    }
    if ($appended) {
        $UI.TxtConsoleOutput.ScrollToEnd()
    }

    $repEvt = $null
    while ($Script:Sync.RepairEventQueue.TryDequeue([ref]$repEvt)) {
        $Script:Sync.RepairStateMap[$repEvt.Id] = [PSCustomObject]@{
            Status  = $repEvt.Status
            Message = $repEvt.Message
            Time    = $repEvt.Time
        }
        $card = $Script:RepairCardUI[$repEvt.Id]
        if ($card) {
            Set-PillAppearance -Border $card.StatusBorder -TextBlock $card.StatusText -Text $repEvt.Status -Tone $repEvt.Status
            $card.ResultText.Text = if ($repEvt.Time) { "$($repEvt.Message)  ($($repEvt.Time))" } else { $repEvt.Message }
            if ($repEvt.Status -in @("Completed", "Skipped", "Warning")) {
                $card.ResultText.Foreground = $Script:BrushConv.ConvertFromString("#CBD5E1")
            } elseif ($repEvt.Status -eq "Failed") {
                $card.ResultText.Foreground = $Script:BrushConv.ConvertFromString("#F87171")
            }
        }

        $doneCount = @($Script:Sync.RepairStateMap.Values | Where-Object { $_.Status -in @("Completed", "Skipped", "Warning", "Failed") }).Count
        $UI.PbRepairProgress.Value = $doneCount
        $UI.TxtRepairCounter.Text  = "$doneCount / 12 Executed"
    }

    if ($Script:ActivePowerShell -and $Script:AsyncHandle -and $Script:AsyncHandle.IsCompleted) {
        try {
            $null = $Script:ActivePowerShell.EndInvoke($Script:AsyncHandle)
        } catch {
            $errMsg = $_.Exception.Message
            $Script:Sync.LogQueue.Enqueue([PSCustomObject]@{
                Time    = (Get-Date).ToString("HH:mm:ss")
                Level   = "ERR"
                Message = "Worker exception: $errMsg"
            })
        } finally {
            try { $Script:ActivePowerShell.Dispose() } catch { }
            try { $Script:ActiveRunspace.Close(); $Script:ActiveRunspace.Dispose() } catch { }
            $Script:ActivePowerShell = $null
            $Script:ActiveRunspace   = $null
            $Script:AsyncHandle      = $null
        }

        if ($Script:Sync.ScanComplete) {
            $Script:Sync.ScanComplete = $false
            Update-AuditDashboard
            Set-UiBusyState -Busy $false -StatusText "Audit Complete — Ready" -Tone "Ok"
        } elseif ($Script:Sync.BatchComplete) {
            $Script:Sync.BatchComplete = $false
            Update-AuditDashboard
            Set-UiBusyState -Busy $false -StatusText "All 12 Repairs Finished" -Tone "Ok"
        } elseif ($Script:Sync.SingleComplete) {
            $Script:Sync.SingleComplete = $false
            Update-AuditDashboard
            Set-UiBusyState -Busy $false -StatusText "Repair Complete — Ready" -Tone "Ok"
        } else {
            Set-UiBusyState -Busy $false -StatusText "Ready" -Tone "Ok"
        }
    }
})

# =======================================================================
# 13. BUTTON & ACTION EVENT HANDLERS
# =======================================================================
function Start-AuditScanOnly {
    Start-BackgroundJob -TaskName "Running Phase 1 Audit..." -ScriptBody @'
        Invoke-SystemAuditScan
        $Sync.ScanComplete = $true
'@
}

function Start-AllRepairs {
    Start-BackgroundJob -TaskName "Running All 12 Repairs..." -ScriptBody @'
        Write-SyncLog "=== STARTING ALL 12 SYSTEM REPAIR ROUTINES ===" "RUN"
        for ($i = 1; $i -le 12; $i++) {
            Invoke-RepairAction -Id $i
        }
        Write-SyncLog "=== ALL 12 REPAIR ROUTINES FINISHED ===" "OK"
        $Sync.BatchComplete = $true
'@
}

function Start-SingleRepair {
    param([int]$Id)
    $meta = $Script:RepairCatalog | Where-Object { $_.Id -eq $Id } | Select-Object -First 1
    $taskLbl = if ($meta) { "Running #$Id ($($meta.Title))..." } else { "Running Repair #$Id..." }
    Start-BackgroundJob -TaskName $taskLbl -ScriptBody @"
        Invoke-RepairAction -Id $Id
        `$Sync.SingleComplete = `$true
"@
}

foreach ($kv in $Script:RepairCardUI.GetEnumerator()) {
    $btn = $kv.Value.RunButton
    $btn.Add_Click({
        param($sender, $e)
        $id = [int]$sender.Tag
        $meta = $Script:RepairCatalog | Where-Object { $_.Id -eq $id } | Select-Object -First 1

        if ($meta.Caution) {
            if ($id -eq 9 -and $Script:Sync.ScanResult -and -not $Script:Sync.ScanResult.Readiness.WindowsOldExists) {
                Start-SingleRepair -Id $id
                return
            }
            Show-FluentConfirm -Title $meta.Title -Body $meta.CautionNote -ConfirmText "Run Repair #$id" -OnConfirm ({
                Start-SingleRepair -Id $id
            }.GetNewClosure())
        } else {
            Start-SingleRepair -Id $id
        }
    })
}

$RunAllHandler = {
    $winOldWarn = if ($Script:Sync.ScanResult -and $Script:Sync.ScanResult.Readiness.WindowsOldExists) {
        "`n`n• C:\Windows.old is currently present and will be permanently removed via official cleanmgr.exe (disabling OS rollback)."
    } else {
        ""
    }
    $msg = "This will sequentially run all 12 maintenance and repair modules, including clearing caches, resetting Windows Update, flushing Event Viewer logs, purging the oldest shadow copy on C:, optimizing fixed drives, and updating Defender signatures.$winOldWarn"
    Show-FluentConfirm -Title "Run All 12 System Repairs?" -Body $msg -ConfirmText "Start All Repairs" -OnConfirm {
        $UI.NavRepairs.IsChecked = $true
        Start-AllRepairs
    }
}
$UI.BtnTopRunAll.Add_Click($RunAllHandler)
$UI.BtnRunAllRepairs.Add_Click($RunAllHandler)

$UI.BtnRescanSide.Add_Click({ Start-AuditScanOnly })

$UI.BtnCopyConsole.Add_Click({
    if ($UI.TxtConsoleOutput.Text) {
        [System.Windows.Clipboard]::SetText($UI.TxtConsoleOutput.Text)
        $UI.TxtMiniLog.Text = "Execution console log copied to clipboard."
    }
})
$UI.BtnClearConsole.Add_Click({
    $UI.TxtConsoleOutput.Clear()
})

# =======================================================================
# 14. LIFECYCLE: RUN ONLY SCANS ON STARTUP & CLEANUP ON CLOSE
# =======================================================================
$Window.Add_ContentRendered({
    $Script:PollTimer.Start()
    Start-AuditScanOnly
})

$Window.Add_Closed({
    try { $Script:PollTimer.Stop() } catch { }
    if ($Script:ActivePowerShell) {
        try { $Script:ActivePowerShell.Stop(); $Script:ActivePowerShell.Dispose() } catch { }
    }
    if ($Script:ActiveRunspace) {
        try { $Script:ActiveRunspace.Close(); $Script:ActiveRunspace.Dispose() } catch { }
    }
})

$null = $Window.ShowDialog()

