<#
.SYNOPSIS
    Read-only hunt for signs that this IIS server was attacked or compromised through NemesIIS
    (CVE-2026-142748), IIS2Bleed (CVE-2026-145705) or CVE-2026-105519.

.DESCRIPTION
    Standalone. Not called by Secure-IISServer.ps1. Patching closes the hole; this looks for what
    may have come through it before the patch went on.

    What it checks:
      - Files: known IOC paths and names, SHA-256 against published hashes, keyed web shells
        (_vti_<6 hex>.aspx), script files in aspnet_client, script files in web roots changed since -Since
      - Accounts: local users named svc_iis<6 hex>, accounts created and group additions since -Since
      - Persistence: Run keys, scheduled tasks, services, WMI event consumers, IIS global modules
      - Running processes: children of w3wp.exe, processes running from IOC paths, svchost.exe outside System32
      - Network: live TCP connections and DNS cache against IOC addresses, ranges, ports and domains
      - Event logs: ASP.NET 1309/1316, BugCheck 0x3B/0x12E, Security 4720/4732/4688, System 7045,
        Sysmon 1/3/22, PowerShell 4104, Defender 1116/1117
      - IIS and HTTPERR logs: exploit request patterns and IOC source addresses

    Severity:
      HIT     Matches a published indicator of compromise. Treat the server as compromised until shown otherwise.
      REVIEW  Exploit attempt or something unusual that needs a person to look. Usually not a compromise by itself.
      INFO    Context only.

    Result            Exit  Meaning
    NO_IOCS_FOUND     0     Nothing matched. This is not proof the server is clean (see below).
    IOCS_FOUND        1     At least one HIT
    ERROR             4     The hunt could not run (for example, not elevated)
    REVIEW            5     No HIT, but at least one REVIEW finding

    What it can't see: the in-memory module that steals machine keys leaves nothing on disk, and
    CVE-2026-105519 has no published request pattern yet. Check your EDR for w3wp.exe starting
    cmd.exe or powershell.exe from 2026-12-08 onwards, whatever this script says.

    Indicator sources (as of 2026-12-11):
      Bitdefender  github.com/bitdefender/malware-ioc  2026_12-nemesiis-iocs.csv
      Huntress     github.com/huntresslabs/threat-intel  2026/2026-12/20261210_IoC_NemesIIS.csv
      Arctic Wolf  NemesIIS blog (exploit source IP, X-NemesIIS / NEMESIIS-RCE markers)
      Rapid7       NemesIIS ETR blog (four source IPs, taken from search snippets: confirm against the post)
      Lab IOCs     github.com/soufianetahiri/iis2bleed-nemesiis-iocs (request patterns from the public PoCs)
      Microsoft    Defender detection Exploit:Win32/IISMemLeak.BT
    The infrastructure rotates. Update the lists at the top of the script as vendors publish more.

    Changes nothing on the server, except one Datto RMM UDF when the variable ResultUDF is 1-30.

.PARAMETER Since
    Only files, events and log lines from this date on are checked. Default 2026-11-25, which covers
    the same loader seen on SQL Servers from 2026-11-30. Also settable with $env:Since.

.PARAMETER SkipLogs
    Skip the IIS and HTTPERR log search, which is the slow part on busy servers. Also $env:SkipLogs = 'true'.

.NOTES
    Version 1.0, 2026-12-11.
    Windows PowerShell 5.1 or later, run as administrator or SYSTEM. Server 2016 to 2025.
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-11-25',
    [switch]$SkipLogs
)

# irm | iex doesn't apply param defaults, so set it here too
if ($Since -lt [datetime]'2000-01-01') { $Since = [datetime]'2026-11-25' }
if ($env:Since)    { try { $Since = [datetime]$env:Since } catch { } }
if ($env:SkipLogs -eq 'true') { $SkipLogs = $true }

# ---------------------------------------------------------------------------------------------
# Indicators. Refanged. Add to these as vendors publish more.
# ---------------------------------------------------------------------------------------------

# Addresses tied to post-exploitation (stagers, C2, payload hosts). An outbound connection is a HIT.
$IocIPs = @{
    '38.33.137.165'   = 'Bitdefender: NemesIIS stager and Cobalt Strike C2'
    '38.33.137.163'   = 'Bitdefender: NemesIIS stager'
    '38.33.137.145'   = 'Bitdefender: NemesIIS stager'
    '38.33.129.162'   = 'Bitdefender: same loader on SQL Servers, stager and beacon'
    '38.33.135.99'    = 'Bitdefender: same loader on SQL Servers, stager and beacon'
    '212.83.162.37'   = 'Bitdefender: dropper host (band.png -> nvm.exe)'
    '149.104.111.71'  = 'Bitdefender/Huntress: PowerShell stager (/x, nw.exe)'
    '177.72.161.228'  = 'Bitdefender: hands-on follow-on activity'
    '45.86.68.64'     = 'Bitdefender: stager (1.ps1)'
    '130.94.109.54'   = 'Bitdefender: stager (x.ps1 -> b.dat)'
    '149.104.83.63'   = 'Bitdefender: stager (x.ps1 -> b.dat)'
    '154.66.106.155'  = 'Bitdefender: download host (fake svchost.exe)'
    '130.12.182.25'   = 'Bitdefender: download host (winhost.exe)'
    '179.43.175.22'   = 'Bitdefender: antivirus-killer download host'
    '91.92.43.233'    = 'Bitdefender: implant download host (updater.exe / client.exe)'
    '45.39.198.18'    = 'Bitdefender/Huntress: cryptominer stager'
    '104.223.123.137' = 'Bitdefender: shellcode loader host (file.exe)'
    '129.226.91.205'  = 'Huntress'
    '38.102.85.181'   = 'Huntress'
    '104.243.43.115'  = 'Huntress: private cryptominer pool'
    '149.56.17.168'   = 'Huntress: stager (Administrator_svc.ps1, recovery-stage.ps1)'
    '132.243.175.158' = 'Huntress: FinalNimAgent.exe host'
    '134.255.225.217' = 'Huntress: miner download host (netsrv.exe)'
    '180.71.194.241'  = 'Huntress/Acronis: b.bat loader on ports 4999 and 5999'
    '38.242.137.130'  = 'Huntress: miner download host (netsrv.exe)'
    '59.96.60.100'    = 'Huntress: batch script host'
}

# Addresses seen sending exploit requests. In IIS logs these mean an attempt, so REVIEW.
$ScannerIPs = @{
    '149.71.98.81'    = 'Bitdefender: NemesIIS scanner'
    '211.167.38.226'  = 'Arctic Wolf: NemesIIS exploit source'
    '67.220.85.202'   = 'Rapid7: NemesIIS source (confirm against the Rapid7 post)'
    '68.164.5.119'    = 'Rapid7: NemesIIS source (confirm against the Rapid7 post)'
    '38.91.107.112'   = 'Rapid7: NemesIIS source (confirm against the Rapid7 post)'
    '91.224.92.155'   = 'Rapid7: NemesIIS source (confirm against the Rapid7 post)'
}

# Bitdefender: the actor rotates through this range.
$IocCidrPrefix = '38.33.137.'

# Unusual remote ports used by the campaign. Any established connection on one is REVIEW.
$IocPorts = 4999, 5999, 21053, 30858, 30853, 30838, 30585, 3083, 3085, 9091, 14571, 49052, 17296, 31638, 8384, 6767, 30004

$IocDomains = @{
    'c05.45-39-198-18.sslip.io'                    = 'Bitdefender/Huntress: cryptominer group'
    '179.43.175.22.nip.io'                         = 'Bitdefender: antivirus-killer download'
    'kaquanhao.oss-cn-hongkong.aliyuncs.com'       = 'Huntress: svchost.exe malware host'
    'td-pool-01.f1push-eino.workers.dev'           = 'Huntress'
    'pub-9156483da38d45109355f96a7ae12cc1.r2.dev'  = 'Huntress: Rust miner dropper host'
    'un.info.np'                                   = 'Huntress: web shell host'
}
# Legitimate services that were abused. Seen in DNS cache = REVIEW, not HIT.
$AbusedDomains = @{
    'filebin.net'    = 'Bitdefender: attacker drop at filebin.net/nemesiis2026'
    'watchtowr.com'  = 'Huntress lists it: public NemesIIS checker calls back here (scan, not attack)'
}

$IocSha256 = @{
    '0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7' = 'Mallox ransomware (svchost.<5 chars>.exe)'
    '56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666' = 'Dropper nvm.exe'
    'bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d' = 'Shellcode loader file.exe'
    '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3' = 'Miner config tesst.json'
    '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0' = 'recovery-stage.ps1'
    '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96' = 'Administrator_svc.ps1'
    '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa' = 'netsrv.exe miner'
    '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2' = 'netsrv.exe miner'
    '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb' = 'Batch script installing netsrv miner'
    '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257' = 'svchost.exe malware (aliyuncs host)'
    '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe' = 'FinalNimAgent.exe'
    '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9' = 'EfsRuntime.cs.gz'
    '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64' = 'Invoke-ConPtyShell.ps1 (reverse shell)'
    '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd' = 'x script (downloads nw.exe)'
    '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820' = 'ASPX web shell'
    '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28' = 'GodPotato-NET4.exe (privilege escalation)'
    '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b' = 'agent-windows-stable Rust miner dropper'
    'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636' = 'Huntress NemesIIS sample'
    'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0' = 'svchost malware'
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'nw.exe'
}

# Exact paths. Existence is a HIT.
$IocPaths = @(
    'C:\Users\Public\nvm.exe', 'C:\Users\Public\updater.exe', 'C:\Users\Public\client.exe',
    'C:\ProgramData\b.bat', 'C:\ProgramData\winsvc.exe', 'C:\ProgramData\WinHost\winhost.exe', 'C:\ProgramData\netsvc',
    'C:\Windows\Temp\b.dat', 'C:\Windows\Temp\svchost.exe', 'C:\Windows\Temp\gp.exe'
)
# Exact paths that are unusual but could be something else. Existence is REVIEW.
$ReviewPaths = @('C:\Windows\Temp\KB')

# File names seen in the campaigns. Found anywhere in the scanned folders = HIT.
$IocFileNames = @(
    'GodPotato-NET4.exe', 'gp.exe', 'm15.dll', 'netsvc.exe', 'nm-helper.exe', 'netsrv.exe', 'nw.exe',
    'FinalNimAgent.exe', 'avkiller_2d.zip', 'v8agent.exe', 'winsvc.exe', 'winhost.exe', 'Travel.dll',
    'tesst.json', 'Administrator_svc.ps1', 'recovery-stage.ps1', 'EfsRuntime.cs', 'EfsRuntime.cs.gz',
    'Invoke-ConPtyShell.ps1', 'agent-windows.exe', 'agent-windows-stable'
)
# nvm.exe is left out on purpose: Node Version Manager uses the same name. C:\Users\Public\nvm.exe is in IocPaths.
# Name patterns. HIT.
$IocNamePatterns = @(
    @{ Rx = '^svchost\.[A-Za-z0-9]{5}\.exe$'; Why = 'Mallox ransomware naming (svchost.<5 chars>.exe)' }
    @{ Rx = '^_vti_[0-9a-f]{6}\.aspx$';       Why = 'Huntress: keyed NemesIIS web shell' }
    @{ Rx = '^o_[a-z0-9]{6}\.txt$';           Why = 'Huntress: command output file in Windows\Temp' }
)

# Strings that tie a command line, script block or file to these campaigns. HIT.
$IocMarkers = @('MARKEROK', 'ARTEX-P5-', '/Wmdrb', '/Swagger/Display/', '/Swagger/Define/', '/Swagger/Activate/',
    '/Swagger/Demonstrate/', 'GodPotato', 'avkiller', 'Invoke-ConPtyShell', 'nemesiis2026', 'NEMESIIS-RCE',
    'NEMESIIS-END', 'FinalNimAgent', 'recovery-stage', 'Administrator_svc', 'EfsRuntime.cs')

# Defender threat names that line up with this activity. HIT.
$DefenderRx = 'IISMemLeak|NemesIIS|WebShell|Webshell|CobaltStrike|Cobalt|Mallox|GodPotato|Potato|CoinMiner|XMRig|Meterpreter|ConPtyShell'

# Children of w3wp.exe that point to command execution through the web app.
$SuspiciousChildren = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'cscript.exe', 'wscript.exe', 'mshta.exe',
    'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'curl.exe', 'whoami.exe', 'net.exe',
    'net1.exe', 'hostname.exe', 'route.exe', 'ipconfig.exe', 'systeminfo.exe', 'tasklist.exe', 'nltest.exe',
    'query.exe', 'quser.exe', 'reg.exe', 'schtasks.exe', 'wmic.exe', 'sc.exe', 'msiexec.exe', 'netstat.exe')

# Generic download-and-run patterns. REVIEW when seen in persistence.
$SuspiciousCmdRx = '(?i)(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|\bIEX\b|Invoke-Expression|DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|certutil.*-urlcache|bitsadmin.*/transfer|mshta\s+http|\\Users\\Public\\|\\Windows\\Temp\\|\\AppData\\Local\\Temp\\)'

# IIS / HTTPERR log rules.
$LogRules = @(
    @{ Name = 'NemesIIS: /.../ path segment';            Sev = 'REVIEW'; Rx = '/\.\.\./' }
    @{ Name = 'NemesIIS: WinSxS in URL';                 Sev = 'REVIEW'; Rx = 'WinSxS' }
    @{ Name = 'NemesIIS: VB code in URL';                Sev = 'REVIEW'; Rx = 'Shared(\+|%20)Sub(\+|%20)New|End(\+|%20)Sub|(#|%23)(If|Const|EndIf)\b|ExternalSource|HttpContext\.Current|Process\.Start' }
    @{ Name = 'NemesIIS: Unicode line break in URL';     Sev = 'REVIEW'; Rx = '%E2%80%A[89]' }
    @{ Name = 'NemesIIS: cookieless segment';            Sev = 'REVIEW'; Rx = '/\((X|S|A|F)\([^)]*\)\)/' }
    @{ Name = 'NemesIIS: mangled stem /:",1)';           Sev = 'REVIEW'; Rx = '/:",1\)' }
    @{ Name = 'NemesIIS: PoC or checker user agent';     Sev = 'REVIEW'; Rx = 'nemesiis' }
    @{ Name = 'IIS2Bleed: short-name request, 404 0 0';  Sev = 'REVIEW'; Rx = '~\d[^ ]* .* 404 0 0 ' }
    @{ Name = 'Web shell request: _vti_<6 hex>.aspx';    Sev = 'HIT';    Rx = '/_vti_[0-9a-f]{6}\.aspx' }
    @{ Name = 'Campaign marker in request';              Sev = 'HIT';    Rx = 'MARKEROK|ARTEX-P5-|/Wmdrb|/Swagger/(Display|Define|Activate|Demonstrate)/' }
)

# ---------------------------------------------------------------------------------------------

$Findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param([ValidateSet('HIT', 'REVIEW', 'INFO')][string]$Severity, [string]$Check, [string]$Detail)
    $Findings.Add([pscustomobject]@{ Severity = $Severity; Check = $Check; Detail = $Detail })
}
$Skipped = New-Object System.Collections.Generic.List[string]

function Get-Matches {
    # Returns the IOC strings found in a piece of text
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    $hits = @()
    foreach ($ip in $IocIPs.Keys)      { if ($Text -match ('(?<![\d.])' + [regex]::Escape($ip) + '(?![\d])')) { $hits += $ip } }
    foreach ($d in $IocDomains.Keys)   { if ($Text -match [regex]::Escape($d)) { $hits += $d } }
    foreach ($m in $IocMarkers)        { if ($Text -match [regex]::Escape($m)) { $hits += $m } }
    foreach ($n in $IocFileNames)      { if ($Text -match ('(?<![\w.-])' + [regex]::Escape($n) + '(?![\w])')) { $hits += $n } }
    foreach ($p in $IocPaths)          { if ($Text -match [regex]::Escape($p)) { $hits += $p } }
    if ($Text -match '38\.33\.137\.\d{1,3}') { $hits += '38.33.137.0/24' }
    $hits | Select-Object -Unique
}

function Get-Events {
    param([hashtable]$Filter, [int]$Max = 5000)
    try { Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop }
    catch {
        if ($_.Exception.Message -notmatch 'No events were found|not found|There is not an event log') {
            $Skipped.Add("Event log $($Filter.LogName): $($_.Exception.Message)")
        }
        @()
    }
}

function Short([string]$s, [int]$n = 220) {
    if ($null -eq $s) { return '' }
    $s = $s -replace '\s+', ' '
    if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s }
}

function Get-IISConfig {
    # Web roots and log folders from applicationHost.config
    $r = [pscustomobject]@{ Installed = $false; Roots = @(); LogDirs = @(); GlobalModules = @() }
    $cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $cfgPath)) { return $r }
    $r.Installed = $true
    [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw
    $roots = @()
    foreach ($vd in $cfg.SelectNodes('//sites/site/application/virtualDirectory')) {
        $p = [Environment]::ExpandEnvironmentVariables($vd.physicalPath)
        if ($p) { $roots += $p.TrimEnd('\') }
    }
    $roots += (Join-Path $env:SystemDrive 'inetpub\wwwroot')
    $r.Roots = $roots | Where-Object { Test-Path -LiteralPath $_ } | Sort-Object -Unique

    $logs = @()
    $def = $cfg.SelectSingleNode('//sites/siteDefaults/logFile')
    if ($def -and $def.directory) { $logs += [Environment]::ExpandEnvironmentVariables($def.directory) }
    foreach ($lf in $cfg.SelectNodes('//sites/site/logFile')) {
        if ($lf.directory) { $logs += [Environment]::ExpandEnvironmentVariables($lf.directory) }
    }
    $logs += (Join-Path $env:SystemDrive 'inetpub\logs\LogFiles')
    $r.LogDirs = $logs | Where-Object { Test-Path -LiteralPath $_ } | Sort-Object -Unique

    $r.GlobalModules = foreach ($m in $cfg.SelectNodes('//system.webServer/globalModules/add')) {
        [pscustomobject]@{ Name = $m.name; Image = [Environment]::ExpandEnvironmentVariables($m.image) }
    }
    $r
}

# ---------------------------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------------------------

function Test-Files {
    param($IIS)
    # Exact paths
    foreach ($p in $IocPaths)    { if (Test-Path -LiteralPath $p) { Add-Finding HIT 'File' "Known IOC path exists: $p" } }
    foreach ($p in $ReviewPaths) { if (Test-Path -LiteralPath $p) { Add-Finding REVIEW 'File' "Unusual path exists (Huntress lists it): $p" } }

    # Ransomware naming in System32
    Get-ChildItem -LiteralPath (Join-Path $env:windir 'System32') -Filter 'svchost.*.exe' -File -ErrorAction SilentlyContinue |
        ForEach-Object { Add-Finding HIT 'File' "Mallox-style file name: $($_.FullName) (created $($_.CreationTime))" }

    # WinSxS aspnet_webadmin default.aspx changed recently (Huntress lists this path)
    Get-ChildItem -LiteralPath (Join-Path $env:windir 'WinSxS') -Directory -Filter '*aspnet_webadmin*' -ErrorAction SilentlyContinue |
        ForEach-Object {
            Get-ChildItem -LiteralPath $_.FullName -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since } |
                ForEach-Object { Add-Finding REVIEW 'File' "WinSxS aspnet_webadmin file changed since $($Since.ToString('yyyy-MM-dd')): $($_.FullName)" }
        }

    # Folders to walk: name checks on everything, hashes on recent files
    $dirs = @(
        @{ Path = (Join-Path $env:windir 'Temp'); Depth = 3 }
        @{ Path = 'C:\Users\Public';               Depth = 4 }
        @{ Path = $env:ProgramData;                 Depth = 2 }
        @{ Path = (Join-Path $env:windir 'System32\config\systemprofile\AppData\Local\Temp'); Depth = 3 }
        @{ Path = (Join-Path $env:windir 'SysWOW64\config\systemprofile\AppData\Local\Temp'); Depth = 3 }
    )
    Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $t = Join-Path $_.FullName 'AppData\Local\Temp'
        if (Test-Path -LiteralPath $t) { $dirs += @{ Path = $t; Depth = 3 } }
    }
    Get-ChildItem -LiteralPath (Join-Path $env:windir 'ServiceProfiles') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $t = Join-Path $_.FullName 'AppData\Local\Temp'
        if (Test-Path -LiteralPath $t) { $dirs += @{ Path = $t; Depth = 3 } }
    }
    foreach ($root in $IIS.Roots) { $dirs += @{ Path = $root; Depth = 30 } }

    $hashExt = '.exe', '.dll', '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.aspx', '.ashx', '.asmx', '.asp', '.zip', '.gz', '.json', '.dat', '.png'
    $seen = @{}
    $hashed = 0
    foreach ($d in $dirs) {
        if (-not $d.Path -or -not (Test-Path -LiteralPath $d.Path)) { continue }
        $files = Get-ChildItem -LiteralPath $d.Path -Recurse -Depth $d.Depth -File -Force -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            if ($seen.ContainsKey($f.FullName)) { continue }
            $seen[$f.FullName] = $true
            if ($IocFileNames -contains $f.Name) { Add-Finding HIT 'File' "IOC file name: $($f.FullName) (created $($f.CreationTime))" }
            foreach ($np in $IocNamePatterns) {
                if ($f.Name -match $np.Rx) { Add-Finding HIT 'File' "$($np.Why): $($f.FullName) (created $($f.CreationTime))" }
            }
            $recent = ($f.LastWriteTime -ge $Since -or $f.CreationTime -ge $Since)
            if ($recent -and $hashExt -contains $f.Extension.ToLower() -and $f.Length -le 60MB) {
                $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                $hashed++
                if ($h -and $IocSha256.ContainsKey($h.ToLower())) {
                    Add-Finding HIT 'File' "Hash match ($($IocSha256[$h.ToLower()])): $($f.FullName)"
                }
            }
        }
    }
    Add-Finding INFO 'File' "Hashed $hashed recent files; walked $($seen.Count) files in temp, Public, ProgramData and web roots"
}

function Test-WebRoots {
    param($IIS)
    if (-not $IIS.Installed) { return }
    $scriptExt = '.aspx', '.ashx', '.asmx', '.asp', '.cshtml', '.vbhtml', '.svc', '.soap', '.master', '.ascx', '.config'
    $shellRx = 'Process\.Start|ProcessStartInfo|cmd\.exe|powershell|Assembly\.Load|FromBase64String\s*\(\s*Request|eval\s*\(\s*Request|System\.Reflection\.Assembly|Shell\.Application|WScript\.Shell'
    foreach ($root in $IIS.Roots) {
        $files = Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $scriptExt -contains $_.Extension.ToLower() }
        foreach ($f in $files) {
            # aspnet_client should hold no server-side pages
            if ($f.FullName -match '\\aspnet_client\\' -and $f.Extension -ne '.config') {
                Add-Finding HIT 'Web root' "Script file in aspnet_client (Huntress web shell location): $($f.FullName) (modified $($f.LastWriteTime))"
                continue
            }
            if ($f.LastWriteTime -ge $Since -or $f.CreationTime -ge $Since) {
                $why = ''
                if ($f.Length -le 2MB -and $f.Extension -ne '.config') {
                    $c = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
                    if ($c -and $c -match $shellRx) { $why = " | contains '$($Matches[0])'" }
                }
                $sev = 'INFO'
                if ($why -or ($f.Directory.Name -in 'App_Start', 'Config', 'system_web') -or ($f.Length -lt 4KB -and $f.Extension -ne '.config')) { $sev = 'REVIEW' }
                Add-Finding $sev 'Web root' "Changed since $($Since.ToString('yyyy-MM-dd')): $($f.FullName) (modified $($f.LastWriteTime), $($f.Length) bytes)$why"
            }
        }
    }
}

function Test-Accounts {
    $users = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction SilentlyContinue
    foreach ($u in $users) {
        if ($u.Name -match '^svc_iis[0-9a-fA-F]{6}$') {
            Add-Finding HIT 'Account' "Local account matches Bitdefender pattern svc_iis<6 hex>: $($u.Name) (disabled: $($u.Disabled))"
        }
    }
    foreach ($e in (Get-Events @{ LogName = 'Security'; Id = 4720; StartTime = $Since } 500)) {
        $x = [xml]$e.ToXml()
        $name = ($x.Event.EventData.Data | Where-Object Name -eq 'TargetUserName').'#text'
        $by   = ($x.Event.EventData.Data | Where-Object Name -eq 'SubjectUserName').'#text'
        $sev  = if ($name -match '^svc_iis[0-9a-fA-F]{6}$') { 'HIT' } else { 'REVIEW' }
        Add-Finding $sev 'Account' "Account created $($e.TimeCreated): $name (by $by)"
    }
    foreach ($e in (Get-Events @{ LogName = 'Security'; Id = 4732; StartTime = $Since } 500)) {
        $x = [xml]$e.ToXml()
        $grp  = ($x.Event.EventData.Data | Where-Object Name -eq 'TargetUserName').'#text'
        $memb = ($x.Event.EventData.Data | Where-Object Name -eq 'MemberSid').'#text'
        $by   = ($x.Event.EventData.Data | Where-Object Name -eq 'SubjectUserName').'#text'
        if ($grp -match 'Administrators|Remote Desktop Users') {
            Add-Finding REVIEW 'Account' "Added to $grp at $($e.TimeCreated): $memb (by $by)"
        }
    }
}

function Test-Persistence {
    param($IIS)
    # Run keys, machine and every loaded user hive
    $runPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object {
        $runPaths += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $runPaths += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($rp in $runPaths) {
        $k = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($p in $k.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
            $val = [string]$p.Value
            $m = Get-Matches $val
            if ($m) { Add-Finding HIT 'Run key' "$rp\$($p.Name) = $(Short $val) | matches: $($m -join ', ')" }
            elseif ($val -match $SuspiciousCmdRx) { Add-Finding REVIEW 'Run key' "$rp\$($p.Name) = $(Short $val)" }
        }
    }

    # Scheduled tasks
    $taskDir = Join-Path $env:windir 'System32\Tasks'
    try {
        foreach ($t in Get-ScheduledTask -ErrorAction Stop) {
            $cmds = ($t.Actions | Where-Object { $_.Execute } | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
            $file = Join-Path $taskDir (($t.TaskPath.TrimStart('\')) + $t.TaskName)
            $created = $null
            if (Test-Path -LiteralPath $file) { $created = (Get-Item -LiteralPath $file -Force).CreationTime }
            $m = Get-Matches $cmds
            $label = "$($t.TaskPath)$($t.TaskName)"
            if ($m) { Add-Finding HIT 'Scheduled task' "$label runs $(Short $cmds) | matches: $($m -join ', ')"; continue }
            if ($cmds -match $SuspiciousCmdRx) { Add-Finding REVIEW 'Scheduled task' "$label runs $(Short $cmds)"; continue }
            if ($created -and $created -ge $Since -and $t.TaskPath -notlike '\Microsoft\*') {
                Add-Finding REVIEW 'Scheduled task' "Created $created : $label runs $(Short $cmds)"
            }
        }
    } catch { $Skipped.Add("Scheduled tasks: $($_.Exception.Message)") }

    # Services
    foreach ($s in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) {
        $m = Get-Matches $s.PathName
        if ($m) { Add-Finding HIT 'Service' "$($s.Name) ($($s.State)): $(Short $s.PathName) | matches: $($m -join ', ')" }
        elseif ($s.PathName -match $SuspiciousCmdRx) { Add-Finding REVIEW 'Service' "$($s.Name) ($($s.State)): $(Short $s.PathName)" }
    }
    foreach ($e in (Get-Events @{ LogName = 'System'; Id = 7045; StartTime = $Since } 500)) {
        $x = [xml]$e.ToXml()
        $n = ($x.Event.EventData.Data | Where-Object Name -eq 'ServiceName').'#text'
        $p = ($x.Event.EventData.Data | Where-Object Name -eq 'ImagePath').'#text'
        $m = Get-Matches $p
        $sev = if ($m) { 'HIT' } elseif ($p -match $SuspiciousCmdRx) { 'REVIEW' } else { 'INFO' }
        Add-Finding $sev 'Service' "Installed $($e.TimeCreated): $n -> $(Short $p)"
    }

    # WMI event consumers (command-line and script consumers are rare on servers)
    foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        foreach ($c in Get-CimInstance -Namespace root\subscription -ClassName $cls -ErrorAction SilentlyContinue) {
            $body = "$($c.CommandLineTemplate) $($c.ExecutablePath) $($c.ScriptText) $($c.ScriptFileName)"
            $m = Get-Matches $body
            $sev = if ($m) { 'HIT' } else { 'REVIEW' }
            Add-Finding $sev 'WMI consumer' "$cls '$($c.Name)': $(Short $body)"
        }
    }

    # IIS native modules outside the IIS folder
    foreach ($gm in $IIS.GlobalModules) {
        $img = $gm.Image
        if (-not $img) { continue }
        $msPath = $img -match '\\(System32|SysWOW64)\\inetsrv\\|\\Microsoft\.NET\\Framework(64)?\\|\\IIS Express\\|\\Microsoft Web Deploy|\\IIS\\Asp\.Net Core Module\\|\\Program Files( \(x86\))?\\IIS\\'
        $f = Get-Item -LiteralPath $img -ErrorAction SilentlyContinue
        $recent = $f -and ($f.LastWriteTime -ge $Since -or $f.CreationTime -ge $Since)
        if (-not $f) { Add-Finding REVIEW 'IIS module' "Global module $($gm.Name) points to a missing file: $img" }
        elseif (-not $msPath -or $recent) {
            $signer = (Get-AuthenticodeSignature -LiteralPath $img -ErrorAction SilentlyContinue).SignerCertificate.Subject
            Add-Finding REVIEW 'IIS module' "Global module $($gm.Name): $img (modified $($f.LastWriteTime), signer: $(if ($signer) { Short $signer 80 } else { 'unsigned' }))"
        }
    }
}

function Test-Processes {
    $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
    $byId = @{}
    foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }
    foreach ($p in $procs) {
        $parent = $byId[[int]$p.ParentProcessId]
        $m = Get-Matches "$($p.ExecutablePath) $($p.CommandLine)"
        if ($m) { Add-Finding HIT 'Process' "PID $($p.ProcessId) $($p.Name): $(Short $p.CommandLine) | matches: $($m -join ', ')"; continue }
        if ($p.Name -ieq 'svchost.exe' -and $p.ExecutablePath -and $p.ExecutablePath -notmatch '\\Windows\\(System32|SysWOW64)\\svchost\.exe$') {
            Add-Finding HIT 'Process' "svchost.exe running from the wrong folder: PID $($p.ProcessId) $($p.ExecutablePath)"
        }
        if ($parent -and $parent.Name -ieq 'w3wp.exe' -and $SuspiciousChildren -contains $p.Name.ToLower()) {
            $pool = if ($parent.CommandLine -match '-ap\s+"([^"]+)"') { $Matches[1] } else { '?' }
            Add-Finding REVIEW 'Process' "w3wp.exe (app pool $pool) is running $($p.Name), PID $($p.ProcessId): $(Short $p.CommandLine)"
        }
    }
}

function Test-Network {
    try {
        foreach ($c in Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.RemoteAddress -notin '0.0.0.0', '::', '127.0.0.1', '::1' }) {
            $ra = $c.RemoteAddress -replace '^::ffff:', ''
            $owner = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
            $desc = "$($c.LocalAddress):$($c.LocalPort) -> ${ra}:$($c.RemotePort) $($c.State), process $owner ($($c.OwningProcess))"
            if ($IocIPs.ContainsKey($ra))       { Add-Finding HIT 'Network' "$desc | $($IocIPs[$ra])"; continue }
            if ($ra.StartsWith($IocCidrPrefix)) { Add-Finding HIT 'Network' "$desc | Bitdefender: 38.33.137.0/24 campaign range"; continue }
            if ($ScannerIPs.ContainsKey($ra))   { Add-Finding REVIEW 'Network' "$desc | $($ScannerIPs[$ra])"; continue }
            if ($c.State -eq 'Established' -and $IocPorts -contains [int]$c.RemotePort) {
                Add-Finding REVIEW 'Network' "$desc | remote port used by the campaign"
            }
        }
    } catch { $Skipped.Add("TCP connections: $($_.Exception.Message)") }

    try {
        foreach ($d in Get-DnsClientCache -ErrorAction Stop) {
            $text = "$($d.Entry) $($d.Data)"
            foreach ($k in $IocDomains.Keys)    { if ($d.Entry -like "*$k") { Add-Finding HIT 'DNS cache' "$($d.Entry) -> $($d.Data) | $($IocDomains[$k])" } }
            foreach ($k in $AbusedDomains.Keys) { if ($d.Entry -like "*$k") { Add-Finding REVIEW 'DNS cache' "$($d.Entry) -> $($d.Data) | $($AbusedDomains[$k])" } }
            if ($d.Data -and ($IocIPs.ContainsKey([string]$d.Data) -or ([string]$d.Data).StartsWith($IocCidrPrefix))) {
                Add-Finding HIT 'DNS cache' "$($d.Entry) resolves to IOC address $($d.Data)"
            }
        }
    } catch { $Skipped.Add("DNS cache: $($_.Exception.Message)") }
}

function Test-EventLogs {
    # ASP.NET 1309: the NemesIIS PoC throws "Cannot use a leading .. to exit above the top directory"
    $e1309 = @(Get-Events @{ LogName = 'Application'; Id = 1309; StartTime = $Since } 5000 |
        Where-Object { $_.Message -match 'leading \.\. to exit above the top directory|/\.\.\./|WinSxS' })
    if ($e1309.Count) {
        Add-Finding REVIEW 'Event log' ("ASP.NET 1309 matching the NemesIIS PoC: {0} events, {1} to {2}" -f $e1309.Count, ($e1309 | Select-Object -Last 1).TimeCreated, $e1309[0].TimeCreated)
    }
    # ASP.NET 1316: ViewState validation failed, expected when a leaked key is tried
    $e1316 = @(Get-Events @{ LogName = 'Application'; Id = 1316; StartTime = $Since } 5000)
    if ($e1316.Count) {
        Add-Finding REVIEW 'Event log' ("ASP.NET 1316 (ViewState validation failed): {0} events, latest {1}. Forged ViewState after a key leak looks like this; so do some bots." -f $e1316.Count, $e1316[0].TimeCreated)
    }
    # BugCheck 0x3B / 0x12E: failed IIS2Bleed attempts can crash HTTP.sys
    foreach ($e in (Get-Events @{ LogName = 'System'; Id = 1001; StartTime = $Since } 200 | Where-Object { $_.Message -match '0x0000003b|0x0000012e' })) {
        Add-Finding REVIEW 'Event log' "BugCheck at $($e.TimeCreated): $(Short $e.Message 160)"
    }
    # Process creation with w3wp.exe as parent: Security 4688 (needs process auditing) and Sysmon 1
    foreach ($e in (Get-Events @{ LogName = 'Security'; Id = 4688; StartTime = $Since } 20000)) {
        $x = [xml]$e.ToXml()
        $parent = ($x.Event.EventData.Data | Where-Object Name -eq 'ParentProcessName').'#text'
        if ($parent -notmatch '\\w3wp\.exe$') { continue }
        $new = ($x.Event.EventData.Data | Where-Object Name -eq 'NewProcessName').'#text'
        $cl  = ($x.Event.EventData.Data | Where-Object Name -eq 'CommandLine').'#text'
        $m = Get-Matches "$new $cl"
        $sev = if ($m) { 'HIT' } elseif ($SuspiciousChildren -contains (Split-Path $new -Leaf).ToLower()) { 'REVIEW' } else { 'INFO' }
        Add-Finding $sev 'Event log' "4688 $($e.TimeCreated): w3wp.exe started $new $(Short $cl 160)"
    }
    foreach ($e in (Get-Events @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 3, 22; StartTime = $Since } 50000)) {
        $x = [xml]$e.ToXml()
        $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        switch ($e.Id) {
            1 {
                $m = Get-Matches "$($d.Image) $($d.CommandLine)"
                if ($m) { Add-Finding HIT 'Sysmon' "1 $($e.TimeCreated): $(Short $d.CommandLine 160) | matches: $($m -join ', ')" }
                elseif ($d.ParentImage -match '\\w3wp\.exe$' -and $SuspiciousChildren -contains (Split-Path $d.Image -Leaf).ToLower()) {
                    Add-Finding REVIEW 'Sysmon' "1 $($e.TimeCreated): w3wp.exe started $(Short $d.CommandLine 160)"
                }
            }
            3 {
                $ip = $d.DestinationIp
                if ($ip -and ($IocIPs.ContainsKey($ip) -or $ip.StartsWith($IocCidrPrefix))) {
                    Add-Finding HIT 'Sysmon' "3 $($e.TimeCreated): $($d.Image) -> ${ip}:$($d.DestinationPort)"
                }
            }
            22 {
                foreach ($k in $IocDomains.Keys) { if ($d.QueryName -like "*$k") { Add-Finding HIT 'Sysmon' "22 $($e.TimeCreated): $($d.Image) looked up $($d.QueryName)" } }
            }
        }
    }
    # PowerShell script blocks
    foreach ($e in (Get-Events @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $Since } 20000)) {
        $m = Get-Matches $e.Message
        if ($m) { Add-Finding HIT 'PowerShell' "4104 $($e.TimeCreated): script block matches $($m -join ', ')" }
    }
    # Defender
    foreach ($e in (Get-Events @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117; StartTime = $Since } 500)) {
        $name = if ($e.Message -match 'Name:\s*(\S+)') { $Matches[1] } else { '?' }
        $path = if ($e.Message -match 'Path:\s*(.+)') { Short $Matches[1] 140 } else { '' }
        $sev = if ($name -match $DefenderRx) { 'HIT' } else { 'REVIEW' }
        Add-Finding $sev 'Defender' "$($e.Id) $($e.TimeCreated): $name $path"
    }
}

function Test-IISLogs {
    param($IIS)
    $dirs = @($IIS.LogDirs) + (Join-Path $env:windir 'System32\LogFiles\HTTPERR') | Where-Object { Test-Path -LiteralPath $_ }
    $files = foreach ($d in $dirs) { Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } }
    $files = @($files)
    if (-not $files.Count) { Add-Finding INFO 'IIS logs' 'No IIS or HTTPERR log files written since the start date'; return }

    $ipRx = (($IocIPs.Keys + $ScannerIPs.Keys) | ForEach-Object { '(?<![\d.])' + [regex]::Escape($_) + '(?![\d])' }) -join '|'
    $ipRx = "$ipRx|(?<![\d.])38\.33\.137\.\d{1,3}(?![\d])"
    $rules = @($LogRules) + @{ Name = 'Request from IOC address'; Sev = 'IP'; Rx = $ipRx }
    $all = ($rules | ForEach-Object { "(?:$($_.Rx))" }) -join '|'

    $stats = @{}
    $mb = [math]::Round((($files | Measure-Object Length -Sum).Sum / 1MB), 0)
    Add-Finding INFO 'IIS logs' "Searched $($files.Count) log files ($mb MB) written since $($Since.ToString('yyyy-MM-dd'))"
    foreach ($hit in (Select-String -LiteralPath $files.FullName -Pattern $all -AllMatches:$false -ErrorAction SilentlyContinue)) {
        $line = $hit.Line
        if ($line.StartsWith('#')) { continue }
        foreach ($r in $rules) {
            if ($line -notmatch $r.Rx) { continue }
            $sev = $r.Sev
            $name = $r.Name
            if ($sev -eq 'IP') {
                $ip = $Matches[0]
                if ($ScannerIPs.ContainsKey($ip)) { $sev = 'REVIEW'; $name = "Request from known exploit source $ip ($($ScannerIPs[$ip]))" }
                elseif ($IocIPs.ContainsKey($ip)) { $sev = 'REVIEW'; $name = "Request from IOC address $ip ($($IocIPs[$ip]))" }
                else { $sev = 'REVIEW'; $name = "Request from 38.33.137.0/24 campaign range ($ip)" }
            }
            if (-not $stats.ContainsKey($name)) { $stats[$name] = [pscustomobject]@{ Sev = $sev; Count = 0; First = $null; Samples = New-Object System.Collections.Generic.List[string] } }
            $s = $stats[$name]
            $s.Count++
            if ($s.Samples.Count -lt 3) { $s.Samples.Add("$(Split-Path $hit.Path -Leaf): $(Short $line 260)") }
        }
    }
    foreach ($k in $stats.Keys) {
        $s = $stats[$k]
        Add-Finding $s.Sev 'IIS logs' ("{0}: {1} lines. e.g. {2}" -f $k, $s.Count, ($s.Samples -join ' || '))
    }
}

# ---------------------------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------------------------

$code = 4
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run as administrator or SYSTEM: the Security log, other users'' folders and process command lines need it.'
    }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        Write-Output 'Note: 32-bit PowerShell. System32 is redirected, so some paths are read from SysWOW64. Run 64-bit PowerShell for full coverage.'
    }

    $start = Get-Date
    Write-Output ("{0:HH:mm:ss} IOC hunt on {1}, looking back to {2:yyyy-MM-dd}" -f $start, $env:COMPUTERNAME, $Since)
    $IIS = Get-IISConfig
    if (-not $IIS.Installed) { Add-Finding INFO 'IIS' 'IIS is not installed. File, persistence and network checks still run (the same loader hit SQL Servers without IIS).' }
    else { Add-Finding INFO 'IIS' "Web roots: $($IIS.Roots -join '; ')" }

    $steps = [ordered]@{
        'Files'          = { Test-Files -IIS $IIS }
        'Web roots'      = { Test-WebRoots -IIS $IIS }
        'Accounts'       = { Test-Accounts }
        'Persistence'    = { Test-Persistence -IIS $IIS }
        'Processes'      = { Test-Processes }
        'Network'        = { Test-Network }
        'Event logs'     = { Test-EventLogs }
    }
    if (-not $SkipLogs -and $IIS.Installed) { $steps['IIS logs'] = { Test-IISLogs -IIS $IIS } }
    elseif ($SkipLogs) { $Skipped.Add('IIS logs: skipped by SkipLogs') }

    foreach ($s in $steps.Keys) {
        Write-Output ("{0:HH:mm:ss} {1}..." -f (Get-Date), $s)
        try { & $steps[$s] } catch { $Skipped.Add("${s}: $($_.Exception.Message)") }
    }

    $hits    = @($Findings | Where-Object Severity -eq 'HIT').Count
    $reviews = @($Findings | Where-Object Severity -eq 'REVIEW').Count
    $status  = if ($hits) { 'IOCS_FOUND' } elseif ($reviews) { 'REVIEW' } else { 'NO_IOCS_FOUND' }
    $code    = @{ NO_IOCS_FOUND = 0; IOCS_FOUND = 1; REVIEW = 5 }[$status]
    $line    = 'RESULT: {0} | Host: {1} | HIT: {2} | REVIEW: {3} | since {4:yyyy-MM-dd} | took {5:N0}s' -f $status, $env:COMPUTERNAME, $hits, $reviews, $Since, ((Get-Date) - $start).TotalSeconds
    $udfText = '{0} | HIT {1} | REVIEW {2} | since {3:yyyy-MM-dd} | checked {4:yyyy-MM-dd HH:mm}' -f $status, $hits, $reviews, $Since, (Get-Date)
} catch {
    $line    = "RESULT: ERROR | Host: $env:COMPUTERNAME | $($_.Exception.Message)"
    $udfText = 'ERROR | {0} | checked {1:yyyy-MM-dd HH:mm}' -f $_.Exception.Message, (Get-Date)
    $code    = 4
}

Write-Output ''
foreach ($sev in 'HIT', 'REVIEW', 'INFO') {
    $set = @($Findings | Where-Object Severity -eq $sev)
    if (-not $set.Count) { continue }
    Write-Output "== $sev ($($set.Count)) =="
    $set | Format-Table Check, Detail -AutoSize -Wrap | Out-String -Width 300 | Write-Output
}
if ($Skipped.Count) {
    Write-Output '== Not checked =='
    $Skipped | ForEach-Object { Write-Output "  $_" }
    Write-Output ''
}
if ($code -eq 1) {
    Write-Output 'At least one published indicator matched. Isolate the server, keep it powered on for your EDR or IR team, and do not just patch and carry on.'
} elseif ($code -eq 5) {
    Write-Output 'Exploit attempts or unusual items found. Check them against your EDR, especially w3wp.exe child processes around the times shown.'
} elseif ($code -eq 0) {
    Write-Output 'No published indicators matched. That is not proof: in-memory key theft leaves nothing on disk. Check EDR for w3wp.exe child processes from 2026-12-08.'
}
Write-Output $line

# Optional: Datto RMM component variable ResultUDF = 1..30 puts the result in that UDF
if ($env:ResultUDF -match '^([1-9]|[12][0-9]|30)$') {
    try {
        if ($udfText.Length -gt 255) { $udfText = $udfText.Substring(0, 255) }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        $key  = $base.CreateSubKey('SOFTWARE\CentraStage')
        $key.SetValue("Custom$($env:ResultUDF)", $udfText, [Microsoft.Win32.RegistryValueKind]::String)
        $key.Close()
        Write-Output "Datto RMM UDF $($env:ResultUDF): $udfText"
    } catch {
        Write-Output "Could not write UDF $($env:ResultUDF): $($_.Exception.Message)"
    }
}

# Exit code only when run as a script file, so pasting into a console doesn't close it
if ($PSCommandPath) { exit $code }
