# ISMS-P PC check - Windows fact collector (READ ONLY, changes no settings)
# Emits a single JSON object on stdout. Keep this file ASCII-only.
# $kw (watch keyword array) and $svcNames (service name array) are prepended by the caller.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
if ($null -eq $kw) { $kw = @() }
if ($null -eq $svcNames) { $svcNames = @() }

$f = [ordered]@{}
$f.elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$bios = Get-CimInstance Win32_BIOS
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$f.hostname = "$env:COMPUTERNAME"
$f.console_user = "$($cs.UserName)"
$f.process_user = "$env:USERDOMAIN\$env:USERNAME"
$f.os_caption = "$($os.Caption)".Trim()
$f.os_version = "$($os.Version)"
$f.os_build = [int]$os.BuildNumber
$f.display_version = "$($cv.DisplayVersion)"
$f.ubr = "$($cv.UBR)"
$f.model = ("$($cs.Manufacturer) $($cs.Model)").Trim()
$f.serial = "$($bios.SerialNumber)".Trim()
$f.part_of_domain = [bool]$cs.PartOfDomain

# --- network ---------------------------------------------------------------
$adapters = @()
foreach ($a in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')) {
    $adapters += [ordered]@{
        desc = "$($a.Description)"
        mac  = "$($a.MACAddress)"
        ips  = @($a.IPAddress | Where-Object { $_ })
        gw   = @($a.DefaultIPGateway | Where-Object { $_ })
    }
}
$f.adapters = @($adapters)

# --- registry hive of the logged-on (console) user ---------------------------
# When elevated with a different admin account, HKCU is the admin's hive, so
# resolve the interactive user's SID and read HKEY_USERS\<SID> instead.
$sid = $null
if ($cs.UserName) {
    try { $sid = (New-Object Security.Principal.NTAccount($cs.UserName)).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
}
if (-not $sid) { $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
$hku = "Registry::HKEY_USERS\$sid"
if (-not (Test-Path $hku)) { $hku = 'HKCU:' }
$shortUser = if ($cs.UserName) { ($cs.UserName -split '\\')[-1] } else { $env:USERNAME }

# --- password / lockout policy -----------------------------------------------
$pol = [ordered]@{ source = 'none' }
if ($f.elevated) {
    $tmp = Join-Path $env:TEMP ("isms_secpol_{0}.cfg" -f $PID)
    secedit /export /cfg $tmp /areas SECURITYPOLICY /quiet | Out-Null
    if (Test-Path $tmp) {
        $c = Get-Content $tmp
        foreach ($k in 'MaximumPasswordAge', 'MinimumPasswordLength', 'PasswordComplexity', 'LockoutBadCount', 'PasswordHistorySize') {
            $m = $c | Select-String -Pattern ("^\s*{0}\s*=\s*(-?\d+)" -f $k) | Select-Object -First 1
            if ($m) { $pol[$k] = [int]$m.Matches[0].Groups[1].Value }
        }
        $pol.source = 'secedit'
        Remove-Item $tmp -Force
    }
}
if ($pol.source -eq 'none') {
    # "net accounts" labels are localized but the line order is fixed:
    # 0 force logoff, 1 min age, 2 max age, 3 min length, 4 history,
    # 5 lockout threshold, 6 lockout duration, 7 observation window, 8 role
    $na = @(net accounts 2>$null | Where-Object { $_ -match ':' })
    if ($na.Count -ge 6) {
        $idx = @{ MaximumPasswordAge = 2; MinimumPasswordLength = 3; LockoutBadCount = 5 }
        foreach ($k in $idx.Keys) {
            $v = ($na[$idx[$k]] -split ':')[-1].Trim()
            if ($v -match '^\d+$') { $pol[$k] = [int]$v } else { $pol[$k] = -1 }
        }
        $pol.source = 'net accounts'
    }
}
$f.password_policy = $pol

$lu = Get-LocalUser -Name $shortUser
$f.local_user = [ordered]@{
    found            = [bool]$lu
    password_expires = if ($lu -and $lu.PasswordExpires) { $lu.PasswordExpires.ToString('yyyy-MM-dd') } else { '' }
    password_last_set = if ($lu -and $lu.PasswordLastSet) { $lu.PasswordLastSet.ToString('yyyy-MM-dd') } else { '' }
    password_required = if ($lu) { [bool]$lu.PasswordRequired } else { $null }
}

# --- guest account -----------------------------------------------------------
$guest = $null
$g = Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' } | Select-Object -First 1
if ($g) { $guest = [ordered]@{ name = "$($g.Name)"; enabled = [bool]$g.Enabled } }
else {
    $g = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Where-Object { $_.SID -like 'S-1-5-21-*-501' } | Select-Object -First 1
    if ($g) { $guest = [ordered]@{ name = "$($g.Name)"; enabled = (-not [bool]$g.Disabled) } }
}
$f.guest = $guest

# --- auto logon --------------------------------------------------------------
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$f.autologon = [ordered]@{
    auto_admin_logon = "$($wl.AutoAdminLogon)"
    default_user     = "$($wl.DefaultUserName)"
    default_password_present = [bool]$wl.DefaultPassword
}

# --- screen saver / inactivity lock --------------------------------------------
$d = Get-ItemProperty "$hku\Control Panel\Desktop"
$dp = Get-ItemProperty "$hku\Software\Policies\Microsoft\Windows\Control Panel\Desktop"
$sysPol = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$f.screensaver = [ordered]@{
    active      = "$($d.ScreenSaveActive)"
    secure      = "$($d.ScreenSaverIsSecure)"
    timeout     = "$($d.ScreenSaveTimeOut)"
    exe         = "$($d.'SCRNSAVE.EXE')"
    pol_active  = "$($dp.ScreenSaveActive)"
    pol_secure  = "$($dp.ScreenSaverIsSecure)"
    pol_timeout = "$($dp.ScreenSaveTimeOut)"
    pol_exe     = "$($dp.'SCRNSAVE.EXE')"
    inactivity_timeout_secs = "$($sysPol.InactivityTimeoutSecs)"
}

# --- shares ------------------------------------------------------------------
$shares = @()
foreach ($s in @(Get-CimInstance Win32_Share)) {
    $shares += [ordered]@{ name = "$($s.Name)"; path = "$($s.Path)"; type = [double]$s.Type }
}
$f.shares = @($shares)
$lm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$f.auto_share_wks = "$($lm.AutoShareWks)"

# --- remote access -------------------------------------------------------------
$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpTcp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$ra = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
$sshd = Get-Service -Name sshd
$tsPol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$f.remote = [ordered]@{
    rdp_deny          = "$($ts.fDenyTSConnections)"
    rdp_nla           = "$($rdpTcp.UserAuthentication)"
    remote_assistance = "$($ra.fAllowToGetHelp)"
    remote_assistance_policy = "$($tsPol.fAllowToGetHelp)"
    remote_assistance_offer  = "$($tsPol.fAllowUnsolicited)"
    sshd_status       = if ($sshd) { "$($sshd.Status)" } else { '' }
}

# --- firewall ------------------------------------------------------------------
$fw = @()
foreach ($p in @(Get-NetFirewallProfile)) {
    $fw += [ordered]@{ name = "$($p.Name)"; enabled = ("$($p.Enabled)" -eq 'True') }
}
if ($fw.Count -eq 0) {
    foreach ($n in 'DomainProfile', 'StandardProfile', 'PublicProfile') {
        $r = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$n"
        if ($r) { $fw += [ordered]@{ name = $n; enabled = ($r.EnableFirewall -eq 1) } }
    }
}
$f.firewall = @($fw)
$f.firewall_products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | ForEach-Object { "$($_.displayName)" })

# --- antivirus -----------------------------------------------------------------
$av = @()
foreach ($a in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)) {
    $av += [ordered]@{ name = "$($a.displayName)"; state = [double]$a.productState }
}
$f.antivirus = @($av)
$mp = Get-MpComputerStatus
if ($mp) {
    $f.defender = [ordered]@{
        antivirus_enabled = [bool]$mp.AntivirusEnabled
        realtime_enabled  = [bool]$mp.RealTimeProtectionEnabled
        signature_date    = if ($mp.AntivirusSignatureLastUpdated) { $mp.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') } else { '' }
        signature_age     = [int]$mp.AntivirusSignatureAge
    }
} else { $f.defender = $null }

# --- updates -------------------------------------------------------------------
$hot = @()
try { $hot = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending) } catch {}
$au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$wu = Get-Service -Name wuauserv
$f.updates = [ordered]@{
    hotfix_count   = $hot.Count
    last_hotfix_id = if ($hot.Count -gt 0) { "$($hot[0].HotFixID)" } else { '' }
    last_hotfix_date = if ($hot.Count -gt 0) { $hot[0].InstalledOn.ToString('yyyy-MM-dd') } else { '' }
    no_auto_update = "$($au.NoAutoUpdate)"
    wuauserv_start = if ($wu) { "$($wu.StartType)" } else { '' }
}

# --- disk encryption -------------------------------------------------------------
$bl = [ordered]@{ source = 'none'; drive = "$env:SystemDrive" }
try {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    $bl.source = 'Get-BitLockerVolume'
    $bl.protection = "$($v.ProtectionStatus)"
    $bl.volume_status = "$($v.VolumeStatus)"
    $bl.percent = [int]$v.EncryptionPercentage
} catch {
    try {
        $code = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')
        if ($null -ne $code) { $bl.source = 'shell'; $bl.shell_code = [int]$code }
    } catch {}
}
$f.bitlocker = $bl

# --- autorun / autoplay ------------------------------------------------------------
$exM = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$exU = Get-ItemProperty "$hku\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
$ap = Get-ItemProperty "$hku\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"
$f.autorun = [ordered]@{
    machine_no_drive_type_autorun = "$($exM.NoDriveTypeAutoRun)"
    user_no_drive_type_autorun    = "$($exU.NoDriveTypeAutoRun)"
    disable_autoplay              = "$($ap.DisableAutoplay)"
}

# --- UAC / SmartScreen ---------------------------------------------------------------
$ss1 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
$ss2 = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
$f.protection = [ordered]@{
    enable_lua          = "$($sysPol.EnableLUA)"
    consent_prompt      = "$($sysPol.ConsentPromptBehaviorAdmin)"
    smartscreen         = "$($ss1.SmartScreenEnabled)"
    smartscreen_policy  = "$($ss2.EnableSmartScreen)"
}

# --- recovery console auto logon (KISA PC-03) ------------------------------------------
$rc = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole'
$f.recovery_console_security_level = "$($rc.SecurityLevel)"

# --- unnecessary services (KISA PC-05) ---------------------------------------------------
$svcs = @()
foreach ($n in $svcNames) {
    $sv = Get-Service -Name $n
    if ($sv) { $svcs += [ordered]@{ name = "$($sv.Name)"; display = "$($sv.DisplayName)"; status = "$($sv.Status)"; start = "$($sv.StartType)" } }
}
$f.services = @($svcs)

# --- file systems of fixed disks (KISA PC-07) ----------------------------------------------
$vols = @()
foreach ($v in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
    $vols += [ordered]@{ drive = "$($v.DeviceID)"; fs = "$($v.FileSystem)" }
}
$f.volumes = @($vols)

# --- boot entries (KISA PC-08). bcdedit needs elevation; labels are localized so count
#     the dashed separator lines: one per entry (boot manager + each OS loader).
$f.boot_entries = $null
if ($f.elevated) {
    $bcd = @(bcdedit 2>$null | Where-Object { $_ -match '^-{5,}\s*$' })
    if ($bcd.Count -gt 0) { $f.boot_entries = $bcd.Count }
}

# --- browser temp files on exit (KISA PC-09) -------------------------------------------------
$ic = Get-ItemProperty "$hku\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache"
$icPolU = Get-ItemProperty "$hku\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache"
$icPolM = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'
$edge = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$f.browser = [ordered]@{
    cache_persistent        = "$($ic.Persistent)"
    cache_persistent_policy = if ("$($icPolM.Persistent)" -ne '') { "$($icPolM.Persistent)" } else { "$($icPolU.Persistent)" }
    edge_clear_on_exit      = "$($edge.ClearBrowsingDataOnExit)"
}

# --- local administrators --------------------------------------------------------------
$admins = @()
try {
    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.Name)" })
} catch {
    $gn = (Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'").Name
    if ($gn) {
        $lines = @(net localgroup $gn 2>$null)
        $start = -1
        for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^-{5,}') { $start = $i + 1; break } }
        if ($start -ge 0) {
            $body = @($lines[$start..($lines.Count - 1)] | Where-Object { $_ -and $_.Trim() })
            if ($body.Count -gt 1) { $admins = @($body[0..($body.Count - 2)] | ForEach-Object { $_.Trim() }) }
        }
    }
}
$f.admins = @($admins)
$f.login_user_short = "$shortUser"

# --- watched software ------------------------------------------------------------------
$names = @()
foreach ($path in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                  "$hku\Software\Microsoft\Windows\CurrentVersion\Uninstall\*") {
    $names += @(Get-ItemProperty $path | Where-Object { $_.DisplayName } | ForEach-Object { "$($_.DisplayName)" })
}
$names += @(Get-AppxPackage | ForEach-Object { "$($_.Name)" })
$hits = @()
foreach ($n in $names) {
    foreach ($k in $kw) {
        if ($k -and $n.ToLower().Contains($k.ToLower())) { $hits += $n; break }
    }
}
$f.software_candidates = @($hits | Sort-Object -Unique)

$f | ConvertTo-Json -Depth 6 -Compress
