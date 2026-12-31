# ISMS-P PC check - Windows fact collector (READ ONLY, changes no settings)
# Emits a single JSON object on stdout. Keep this file ASCII-only.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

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

# --- services (KISA PC-05; which ones are unnecessary is decided when judging) -----------
$svcs = @()
foreach ($sv in @(Get-Service)) {
    $svcs += [ordered]@{ name = "$($sv.Name)"; display = "$($sv.DisplayName)"; status = "$($sv.Status)"; start = "$($sv.StartType)" }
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

# --- installed software (judged on the Rust side and again by the admin) ----------------
$names = @()
foreach ($path in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                  "$hku\Software\Microsoft\Windows\CurrentVersion\Uninstall\*") {
    $names += @(Get-ItemProperty $path | Where-Object { $_.DisplayName } | ForEach-Object { "$($_.DisplayName)" })
}
$names += @(Get-AppxPackage | ForEach-Object { "$($_.Name)" })
$f.installed_software = @($names | Sort-Object -Unique)

# --- extra facts for the internal-rule items (IN-xx) ------------------------------------
$x = [ordered]@{}
$vers = @()
foreach ($path in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                  "$hku\Software\Microsoft\Windows\CurrentVersion\Uninstall\*") {
    foreach ($e in @(Get-ItemProperty $path | Where-Object { $_.DisplayName -and $_.DisplayVersion })) {
        $vers += [ordered]@{ name = "$($e.DisplayName)"; version = "$($e.DisplayVersion)" }
    }
}
$x.software_versions = @($vers)

$accts = @()
foreach ($u in @(Get-LocalUser)) {
    $accts += [ordered]@{ name = "$($u.Name)"; enabled = [bool]$u.Enabled; password_required = [bool]$u.PasswordRequired }
}
$x.local_accounts = @($accts)

$smb10 = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'
$x.smb1_server = "$($lm.SMB1)"
$x.smb1_client_start = "$($smb10.Start)"

$cdp = Get-ItemProperty "$hku\Software\Microsoft\Windows\CurrentVersion\CDP"
$hs = Get-Service -Name icssvc
$ics = Get-Service -Name SharedAccess
$x.near_share = "$($cdp.NearShareChannelUserAuthzPolicy)"
$x.hotspot_service = if ($hs) { "$($hs.Status)" } else { '' }
$x.ics_service = if ($ics) { "$($ics.Status)" } else { '' }

$od = Get-ItemProperty "$hku\Software\Microsoft\OneDrive\Accounts\Personal"
$x.onedrive_personal = "$($od.UserEmail)"

$usb = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR'
$rs = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices'
$rsDisk = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'
$x.usbstor_start = "$($usb.Start)"
$x.removable_deny_all = "$($rs.Deny_All)"
$x.removable_deny_write = "$($rsDisk.Deny_Write)"

$sb = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
$x.secure_boot = "$($sb.UEFISecureBootEnabled)"
# Office macro policy / user setting per app (16.0 = Office 2016 and later, incl. Microsoft 365)
$macro = @()
foreach ($app in 'Word', 'Excel', 'PowerPoint') {
    $polKey = "$hku\Software\Policies\Microsoft\Office\16.0\$app\Security"
    $usrKey = "$hku\Software\Microsoft\Office\16.0\$app\Security"
    if (-not (Test-Path "$hku\Software\Microsoft\Office\16.0\$app")) { continue }
    $mp1 = Get-ItemProperty $polKey
    $mu1 = Get-ItemProperty $usrKey
    $macro += [ordered]@{
        app            = $app
        vba_warnings   = if ("$($mp1.VBAWarnings)" -ne '') { "$($mp1.VBAWarnings)" } else { "$($mu1.VBAWarnings)" }
        block_internet = "$($mp1.blockcontentexecutionfrominternet)"
    }
}
$x.office_macro = @($macro)

$dns = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$x.llmnr_enable_multicast = "$($dns.EnableMulticast)"
$nb = @()
foreach ($i in @(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_*')) {
    if ($null -ne $i.NetbiosOptions) { $nb += [int]$i.NetbiosOptions }
}
$x.netbios_options = @($nb)

$x.domain_joined = if ($cs.PartOfDomain) { 'YES' } else { 'NO' }
$x.azure_ad_joined = ''
$x.mdm_url = ''
foreach ($line in @(dsregcmd /status 2>$null)) {
    if ($line -match '^\s*AzureAdJoined\s*:\s*(\S+)') { $x.azure_ad_joined = $Matches[1] }
    if ($line -match '^\s*MdmUrl\s*:\s*(\S+)') { $x.mdm_url = $Matches[1] }
}

$w32 = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
$w32svc = Get-Service -Name W32Time
$x.w32time_type = "$($w32.Type)"
$x.w32time_start = if ($w32svc) { "$($w32svc.StartType)" } else { '' }

$evSec = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security'
$evSecPol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'
$evSvc = Get-Service -Name EventLog
# policy value is in KB, the service value is in bytes
$x.security_log_max_bytes = if ("$($evSecPol.MaxSize)" -ne '') { "$([int64]$evSecPol.MaxSize * 1024)" } else { "$($evSec.MaxSize)" }
$x.eventlog_service = if ($evSvc) { "$($evSvc.Status)" } else { '' }

# inventory only (not judged): auto-start entries and browser extensions
$start = @()
foreach ($rk in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
                "$hku\Software\Microsoft\Windows\CurrentVersion\Run") {
    $rp = Get-ItemProperty $rk
    if ($rp) {
        foreach ($pr in $rp.PSObject.Properties) {
            if ($pr.Name -notlike 'PS*') { $start += "Run: $($pr.Name) = $($pr.Value)" }
        }
    }
}
$profileDir = if ($cs.UserName) { "$env:SystemDrive\Users\$shortUser" } else { "$env:USERPROFILE" }
foreach ($sd in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
                "$profileDir\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup") {
    foreach ($it in @(Get-ChildItem -Path $sd -File)) {
        if ($it.Name -ne 'desktop.ini') { $start += "Startup: $($it.Name)" }
    }
}
$x.startup_items = @($start)

$exts = @()
foreach ($br in @(@('Chrome', 'Google\Chrome\User Data'), @('Edge', 'Microsoft\Edge\User Data'),
                  @('Brave', 'BraveSoftware\Brave-Browser\User Data'), @('Whale', 'Naver\Naver Whale\User Data'))) {
    $root = "$profileDir\AppData\Local\$($br[1])"
    foreach ($ed in @(Get-ChildItem -Path "$root\*\Extensions\*" -Directory)) {
        $vd = Get-ChildItem -Path $ed.FullName -Directory | Sort-Object Name -Descending | Select-Object -First 1
        if (-not $vd) { continue }
        $name = ''
        try {
            $mf = Get-Content -LiteralPath "$($vd.FullName)\manifest.json" -Raw -Encoding UTF8 | ConvertFrom-Json
            $name = "$($mf.name)"
            if ($name -match '^__MSG_(.+)__$') {
                $key = $Matches[1]
                $loc = if ($mf.default_locale) { "$($mf.default_locale)" } else { 'en' }
                $msg = Get-Content -LiteralPath "$($vd.FullName)\_locales\$loc\messages.json" -Raw -Encoding UTF8 | ConvertFrom-Json
                $hit = $msg.PSObject.Properties | Where-Object { $_.Name -ieq $key } | Select-Object -First 1
                $name = if ($hit) { "$($hit.Value.message)" } else { '' }
            }
        } catch {}
        if (-not $name) { $name = '(unknown)' }
        $exts += "$($br[0]): $name ($($ed.Name))"
    }
}
$x.browser_extensions = @($exts | Sort-Object -Unique)

$f.extra = $x

$f | ConvertTo-Json -Depth 6 -Compress
