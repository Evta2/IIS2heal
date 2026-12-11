<#
.SYNOPSIS
    N-able launcher for IIS2heal: patches the December 2026 IIS flaws and rotates ASP.NET machine keys
    automatically, but never restarts the server.

.DESCRIPTION
    Add this script to N-central (Script/Software Repository) or N-sight RMM (Script Manager) and run it as a
    recurring task, for example nightly. Each run downloads Secure-IISServer.ps1 from the IIS2heal repository
    and runs it with:
      RebootAfter = false   fixed: this launcher never restarts the server, and has no option to
      Apply       = true    rotate the machine keys without asking, once all fixes are in effect
      KeyMode     = Remove  unless -KeyMode Replace is passed

    So a server goes through these runs:
      1. Installs the missing updates. Result WAITING_FOR_REBOOT (exit 2, shows as failed).
      2. Someone restarts it, or your normal patch window does.
      3. The next scheduled run finds all fixes in effect and rotates the keys. IIS stops and starts for a
         few seconds and everyone signed in to the sites is signed out. Result COMPLETE (exit 0).
      4. Every run after that: COMPLETE, nothing changed. The rotation script records that it ran and doesn't
         rotate again unless -Force true is passed.

    Schedule the task out of hours: step 3 bounces IIS at whatever time the first run after the restart lands.

    Exit codes are the wrapper's own, so N-able marks anything non-zero as failed:
      0 COMPLETE or RESTART_SCHEDULED   1 FAILED   2 WAITING_FOR_REBOOT   3 OUT_OF_SCOPE   4 ERROR
      5 NEEDS_REVIEW                    6 KEYS_TO_REVIEW (only with -Apply false)          7 ALREADY_RUNNING

    The last RESULT line also goes to HKLM\SOFTWARE\Axon\IIS2heal (LastResult, LastExitCode, LastRun), so it
    can be read by a custom service, an AMP or a remote registry query without opening the task output.

    Parameters are plain strings, so they work in the N-central and N-sight "command line parameters" box,
    for example:  -KeyMode Replace   or   -Apply false

.PARAMETER Apply
    true (default): rotate keys without asking. false: report only, and end with KEYS_TO_REVIEW where
    web.config holds a machineKey or passwords.

.PARAMETER KeyMode
    Remove (default): keys written into web.config are set to AutoGenerate,IsolateApps.
    Replace: new random keys are written into web.config. Use this if an app needs a fixed key.

.PARAMETER Force
    true: rotate again even if an earlier run already rotated, or rotate on Server 2016/23H2.
    Don't leave this on in a recurring task: it would rotate, and sign everyone out, on every run.

.NOTES
    Version 1.0, 2026-12-11. Windows PowerShell 5.1, run as SYSTEM (the N-able agent's default) or administrator.
    Set the task timeout to at least 120 minutes: one run can install the .NET and Windows updates.
    Anyone who can change the IIS2heal repository can run code as SYSTEM on every server this runs on.
#>
param(
    [string]$Apply   = 'true',
    [string]$KeyMode = 'Remove',
    [string]$Force   = ''
)

$Url = 'https://raw.githubusercontent.com/axoncs/IIS2heal/refs/heads/main/Secure-IISServer.ps1'

function Save-Result {
    param([string]$Line, [int]$Code)
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        $key  = $base.CreateSubKey('SOFTWARE\Axon\IIS2heal')
        $key.SetValue('LastResult',   $Line, [Microsoft.Win32.RegistryValueKind]::String)
        $key.SetValue('LastExitCode', $Code, [Microsoft.Win32.RegistryValueKind]::DWord)
        $key.SetValue('LastRun', (Get-Date -Format 'yyyy-MM-dd HH:mm'), [Microsoft.Win32.RegistryValueKind]::String)
        $key.Close()
    } catch {
        Write-Output "Could not write the result to the registry: $($_.Exception.Message)"
    }
}

function Stop-Launcher {
    # For failures before the wrapper runs: same RESULT format and exit code as the wrapper's ERROR
    param([string]$Detail)
    $line = "RESULT: ERROR | Host: $env:COMPUTERNAME | $Detail"
    Write-Output $line
    Save-Result -Line $line -Code 4
    exit 4
}

if ($Apply -notmatch '^(true|false)$')        { Stop-Launcher "Apply must be true or false, not '$Apply'" }
if ($KeyMode -notmatch '^(Remove|Replace)$')  { Stop-Launcher "KeyMode must be Remove or Replace, not '$KeyMode'" }
if ($Force -and $Force -notmatch '^(true|false)$') { Stop-Launcher "Force must be true or false, not '$Force'" }

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

$work = Join-Path $env:windir 'Temp\IISSecure'
New-Item -ItemType Directory -Path $work -Force | Out-Null
$file = Join-Path $work 'Secure-IISServer.ps1'

try {
    Invoke-WebRequest -Uri $Url -OutFile $file -UseBasicParsing -ErrorAction Stop
} catch {
    Stop-Launcher "download of $Url failed: $($_.Exception.Message)"
}
if ((Get-Content -LiteralPath $file -Raw) -notmatch 'RESULT:') {
    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    Stop-Launcher "$Url did not return the wrapper script"
}

# The N-able agent can run scripts in 32-bit PowerShell; the wrapper and its updates need the 64-bit one
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $psExe = "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe" }
else                                                                              { $psExe = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" }

# The wrapper reads its options from environment variables. The child process inherits these.
$env:RebootAfter = 'false'      # never restart the server; not a parameter on purpose
$env:Apply       = $Apply
$env:KeyMode     = $KeyMode
if ($Force) { $env:Force = $Force } else { Remove-Item Env:\Force -ErrorAction SilentlyContinue }
Remove-Item Env:\ResultUDF -ErrorAction SilentlyContinue   # Datto only

$lines = New-Object System.Collections.Generic.List[string]
& $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file | ForEach-Object {
    $l = [string]$_
    $lines.Add($l)
    Write-Output $l
}
$code = $LASTEXITCODE
Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue

$result = $lines | Where-Object { $_ -match '^RESULT:' } | Select-Object -Last 1
if (-not $result) { $result = "RESULT: ERROR | Host: $env:COMPUTERNAME | the wrapper ended without a RESULT line (exit $code)"; $code = 4 }

# ALREADY_RUNNING means another run is going and will write its own result
if ($result -notmatch '^RESULT:\s*ALREADY_RUNNING') { Save-Result -Line $result -Code $code }

exit $code
