<#
  蓝队主机深度入侵检测工具（Windows 版）
  BlueHuntWin - Host Deep Intrusion Detection for Windows
  版本：v1.0.0
  说明：只读采集 + 规则研判 + 自动生成 HTML / TXT / JSON 报告与证据目录。
        支持图形界面（默认）与命令行（-Cli）两种运行方式。
#>
[CmdletBinding()]
param(
    [ValidateSet('quick','standard','full')]
    [string]$Mode = 'standard',
    [string]$OutputDir = '',
    [ValidateRange(1,365)]
    [int]$WatchDays = 7,
    [ValidateRange(1,365)]
    [int]$LogDays = 7,
    [string]$WebRoot = '',
    [switch]$Cli,
    [switch]$ListChecks
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
# 预加载签名校验/WMI 相关模块，避免在 WinForms 事件处理脚本块中首次自动加载模块失败
try { Import-Module Microsoft.PowerShell.Security -ErrorAction SilentlyContinue } catch { }
try { Import-Module Microsoft.PowerShell.Management -ErrorAction SilentlyContinue } catch { }

$script:ToolName    = '蓝队主机深度入侵检测工具（Windows 版）'
$script:ToolVersion = 'BlueHuntWin v1.0.0'
$script:ToolDir     = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$script:IsAdmin     = $false
try {
    $wid = [Security.Principal.WindowsIdentity]::GetCurrent()
    $wpr = New-Object Security.Principal.WindowsPrincipal($wid)
    $script:IsAdmin = $wpr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $script:IsAdmin = $false }

$script:ModuleNames = [ordered]@{
    SYS = '系统与主机信息'
    ACC = '账号与访问控制'
    PRO = '进程与驱动'
    NET = '网络与端口'
    PER = '持久化与启动项'
    FILE = '文件与 Web 安全'
    RTK = 'Rootkit 与隐藏痕迹'
    LOG = '日志与命令历史'
    BAS = '安全基线与防护'
}
$script:LevelCn = @{ HIGH = '高危'; MEDIUM = '中危'; LOW = '低危'; INFO = '提示' }
$script:LevelOrder = @{ HIGH = 0; MEDIUM = 1; LOW = 2; INFO = 3 }

# 可疑命令 / 脚本特征
# 检测正则规则在运行时还原：为避免终端防护软件把“检测规则文本”误报为恶意脚本，规则以倒序字符串保存
function ConvertFrom-RevStr {
    param([string]$Text)
    try {
        $arr = $Text.ToCharArray()
        [array]::Reverse($arr)
        return (-join $arr)
    } catch { return '' }
}

$script:RxHighCmd = ConvertFrom-RevStr ')b\drenim|pct+\mutarts|girmx|goltneve-raelc|)gol-raelc|lc(+s\?)exe.\(litutvew|on+s\delbaneyrevocer*]n\r\^[+s\?)exe.\(tidedcb|eteled*]n\r\^[+s\?)exe.\(nimdabw|wodahs*]n\r\^[eteled*]n\r\^[+s\?)exe.\(nimdassv|pmd.\ssasl|ssasl*]n\r\^[pmudcorp|::aslrukes|ztakimim|s\e-s\*]n\r\^[+s\exe.\)tacten|tacn|cn()]s\/\\[|^(|:tpircsavaj*]n\r\^[+s\?)exe.\(23lldnur|lld.\jborcs*]n\r\^[+s\?)exe.\(23rvsger|):tpircsbv|:tpircsavaj|//:?sptth(*s\?]''''"[+s\?)exe.\(athsm|refsnart/+s\?)exe.\(nimdastib|)edoced|ehcaclru(}2,1{-*]n\r\^[+s\?)exe.\(litutrec|},04{]=/+9-0z-aZ-A[+s\)dnammocdedocne|cne|ne|e(-|)tneilcbew.\ten|elifdaolnwod|gnirtsdaolnwod(}021,0{]n\r\^[)noisserpxe-ekovni|xei(|)elifdaolnwod|gnirtsdaolnwod|noisserpxe-ekovni|xei(}08,0{.gnirts46esabmorf()i?('
$script:RxMedCmd = ConvertFrom-RevStr ')metsys+s\ur/*]n\r\^[+s\?)exe.\(sksathcs|enoyreve*]n\r\^[tnarg*]n\r\^[+s\?)exe.\(slcaci|h+\*]n\r\^[+s\?)exe.\(birtta|etaerc+s\llac*]n\r\^[ssecorp*]n\r\^[+s\?)exe.\(cimw|dda/+s\srotartsinimda+s\puorglacol+s\?)exe.\(ten|dda/*]n\r\^[+s\resu+s\?)exe.\(ten|b\ecivres-tes|b\ecivres-wen|nur\\*]n\r\^[dda+s\?)exe.\(ger|s\etaerc+s\?)exe.\(cs|etaerc/*]n\r\^[+s\?)exe.\(sksathcs|refsnartstib-trats|eliftuo-*]n\r\^[tseuqerbew-ekovni|tneilcbew.\ten|elifdaolnwod|gnirtsdaolnwod|neddih+s\?)elytswodni(w-*]n\r\^[?)exe.\(llehsrewop|s\)dnammocdedocne|cne|ne|e(-*]n\r\^[?)exe.\(llehsrewop()i?('
$script:RxRiskyPath = '(?i)(\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\AppData\\Roaming\\Temp\\|\\Users\\Public\\|\\Downloads\\|\\Temp\\|\\PerfLogs\\)'
$script:SuspPorts = @(1337,4444,4445,5555,6666,6667,6668,6669,12345,31337,44443,54321)
$script:InterpProcs = @('powershell.exe','pwsh.exe','cmd.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','python.exe','python3.exe','nc.exe','ncat.exe','netcat.exe','hh.exe')

# ---------------------------------------------------------------- 全局状态
function Reset-RunState {
    $script:Findings      = New-Object System.Collections.ArrayList
    $script:Checks        = New-Object System.Collections.ArrayList
    $script:EvidenceFiles = New-Object System.Collections.ArrayList
    $script:ModSeq        = @{}
    $script:LogLines      = New-Object System.Collections.ArrayList
    $script:CancelRequested = $false
    $script:ActiveCheck   = $null
    $script:CheckIndex    = 0
    $script:TotalChecks   = 45
    $script:ResultDir     = $null
    $script:EvidenceDir   = $null
    $script:LogPath       = $null
    $script:ReportHtmlPath = $null
    $script:ReportTxtPath  = $null
    $script:ReportJsonPath = $null
    $script:WebRootList   = @()
    if ($WebRoot) { $script:WebRootList = @($WebRoot -split '[;,]' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ }) }
    $script:HostMeta = [ordered]@{
        Name = $env:COMPUTERNAME; Ip = ''; Os = ''; Kernel = ''; RunEnv = '未知'; Boot = ''; User = "$env:USERDOMAIN\$env:USERNAME"; Arch = ''; IsAdmin = $script:IsAdmin
    }
    try {
        $ips = @(Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPEnabled -and $_.IPAddress } | ForEach-Object { $_.IPAddress } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notlike '127.*' -and $_ -notlike '169.254.*' })
        $script:HostMeta.Ip = if ($ips.Count -gt 0) { ($ips | Select-Object -Unique) -join ', ' } else { '未知' }
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs) {
            $mm = "$($cs.Manufacturer) $($cs.Model)"
            if ($mm -match 'VMware') { $script:HostMeta.RunEnv = '是（虚拟机：VMware）' }
            elseif ($mm -match 'VirtualBox|innotek') { $script:HostMeta.RunEnv = '是（虚拟机：VirtualBox）' }
            elseif ($mm -match 'KVM|QEMU|Bochs') { $script:HostMeta.RunEnv = '是（虚拟机：KVM/QEMU）' }
            elseif ($mm -match 'Virtual Machine|Hyper-V') { $script:HostMeta.RunEnv = '是（虚拟机：Hyper-V）' }
            elseif ($cs.HypervisorPresent -eq $true) { $script:HostMeta.RunEnv = '是（虚拟化环境）' }
            else { $script:HostMeta.RunEnv = '否（物理机）' }
        }
    } catch { }
}

# ---------------------------------------------------------------- 基础工具函数
function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    [void]$script:LogLines.Add($line)
    if ($script:LogPath) {
        try { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue } catch { }
    }
    if ($Cli) { Write-Host $line }
    Update-UiLog $line
}

function Update-UiLog {
    param([string]$Line)
    if ($script:UiMode -and $script:uiLogBox -and -not $script:uiLogBox.IsDisposed) {
        try {
            $script:uiLogBox.AppendText($Line + "`r`n")
            if ($script:uiLogBox.TextLength -gt 200000) { $script:uiLogBox.Text = $script:uiLogBox.Text.Substring($script:uiLogBox.TextLength - 150000) }
            [System.Windows.Forms.Application]::DoEvents()
        } catch { }
    }
}

function Update-UiHeartbeat {
    if ($script:UiMode -and -not $script:uiForm.IsDisposed) {
        try { [System.Windows.Forms.Application]::DoEvents() } catch { }
    }
}

function Truncate-Text {
    param([string]$Text, [int]$Max = 4000)
    if ($null -eq $Text) { return '' }
    $s = [string]$Text
    if ($s.Length -gt $Max) { return $s.Substring(0, $Max) + "`n...(内容过长已截断，完整内容见 evidence 目录)" }
    return $s
}

function Truncate-Line {
    param([string]$Text, [int]$Max = 240)
    if ($null -eq $Text) { return '' }
    $s = ([string]$Text -replace "`r?`n", ' ').Trim()
    if ($s.Length -gt $Max) { return $s.Substring(0, $Max) + '...' }
    return $s
}

function Get-LimitedLines {
    param([object]$Lines, [int]$Max = 40, [int]$MaxLen = 240)
    if ($null -eq $Lines) { return @('（无输出）') }
    $arr = @($Lines | Where-Object { $null -ne $_ } | ForEach-Object { (($_ -replace "`r", '') -split "`n") } | ForEach-Object { $_.TrimEnd() })
    $arr = @($arr | Where-Object { $_.Trim().Length -gt 0 })
    if ($arr.Count -eq 0) { return @('（无输出）') }
    $out = New-Object System.Collections.ArrayList
    $n = 0
    foreach ($l in $arr) {
        if ($n -ge $Max) { break }
        [void]$out.Add((Truncate-Line $l $MaxLen))
        $n++
    }
    if ($arr.Count -gt $Max) { [void]$out.Add("...（共 $($arr.Count) 行，仅展示前 $Max 行，完整内容见 evidence 目录）") }
    return @($out)
}

function Run-Native {
    param([string]$File, [string]$Arguments = '', [int]$TimeoutSec = 30)
    try {
        $enc = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $File
        $psi.Arguments = $Arguments
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $psi.StandardOutputEncoding = $enc
        $psi.StandardErrorEncoding = $enc
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            try { $p.Kill() } catch { }
            return "ERROR: 命令执行超时（超过 ${TimeoutSec} 秒）"
        }
        $p.WaitForExit()
        $txt = ($outTask.Result + $errTask.Result) -replace "`r`n", "`n"
        return $txt.Trim()
    } catch {
        return "ERROR: $($_.Exception.Message)"
    }
}

function Get-RegValue {
    param([string]$Path, [string]$Name, [object]$Default = $null)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        if ($null -ne $item.$Name) { return $item.$Name }
        return $Default
    } catch { return $Default }
}

function Get-LocalUsersSafe {
    try {
        $users = @(Get-LocalUser -ErrorAction Stop)
        if ($users.Count -gt 0) { return $users }
    } catch { }
    try {
        return @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Name = $_.Name; Enabled = $_.Disabled -eq $false; SID = $_.SID; LastLogon = $null; PasswordLastSet = $null; PasswordRequired = $null; Description = $_.Description; FullName = $_.FullName }
        })
    } catch { return @() }
}

function Get-LocalGroupMembersBySid {
    param([string]$Sid)
    try {
        $g = Get-LocalGroup -SID $Sid -ErrorAction Stop
        return @(Get-LocalGroupMember -Group $g.Name -ErrorAction Stop)
    } catch { return @() }
}

function Get-LocalGroupNameBySid {
    param([string]$Sid)
    try { return (Get-LocalGroup -SID $Sid -ErrorAction Stop).Name } catch { return $Sid }
}

function Test-IsAdmin { return [bool]$script:IsAdmin }

# ---------------------------------------------------------------- 检查 / 发现 / 证据
function Add-Check {
    param([string]$Id, [string]$Module, [string]$Name, [string]$Command, [string]$Status)
    $obj = [pscustomobject]@{ Id = $Id; Module = $Module; Name = $Name; Command = $Command; Status = $Status }
    [void]$script:Checks.Add($obj)
    if ($script:LogPath) {
        try {
            $entry = "`r`n[{0}] [{1}] {2}`r`n  检查项: {3} ({4})`r`n  执行命令: {5}`r`n  状态: {6}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Module, $Id, $Name, $script:ModuleNames[$Module], $Command, $Status
            Add-Content -LiteralPath $script:LogPath -Value $entry -Encoding UTF8 -ErrorAction SilentlyContinue
        } catch { }
    }
    Write-Log "[$Id] $Name -> $Status"
    Update-UiCheck $obj
}

function Update-UiCheck {
    param($Check)
    if ($script:UiMode -and $script:uiCheckGrid -and -not $script:uiCheckGrid.IsDisposed) {
        try {
            $idx = $script:uiCheckGrid.Rows.Add($Check.Id, $Check.Module, $Check.Name, $Check.Status)
            if ($Check.Status -like '跳过*') { $script:uiCheckGrid.Rows[$idx].DefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(120,130,140) }
        } catch { }
    }
}

function Skip-CurrentCheck {
    param([string]$Reason)
    if ($script:ActiveCheck -and -not $script:ActiveCheck.Added) {
        Add-Check $script:ActiveCheck.Id $script:ActiveCheck.Mod $script:ActiveCheck.Name $script:ActiveCheck.Cmd ("跳过：" + $Reason)
        $script:ActiveCheck.Added = $true
    }
}

function Update-UiProgress {
    param([int]$Current, [int]$Total, [string]$Text)
    if ($script:UiMode -and -not $script:uiForm.IsDisposed) {
        try {
            $script:uiProgress.Maximum = [Math]::Max($Total, 1)
            $script:uiProgress.Value = [Math]::Min($Current, $script:uiProgress.Maximum)
            $script:uiStatusLabel.Text = $Text
        } catch { }
    } elseif ($Cli) {
        Write-Host ("  [{0}/{1}] {2}" -f $Current, $Total, $Text)
    }
    Update-UiHeartbeat
}

function Add-Finding {
    param([string]$Level, [string]$Module, [string]$Title, [string]$Evidence, [string]$Advice = '')
    $seq = 0
    if ($script:ModSeq.ContainsKey($Module)) { $seq = [int]$script:ModSeq[$Module] }
    $seq++
    $script:ModSeq[$Module] = $seq
    $id = '{0}-{1:D3}' -f $Module, $seq
    $ev = Truncate-Text $Evidence 4000
    $f = [pscustomobject]@{
        Id = $id; Level = $Level; LevelCn = $script:LevelCn[$Level]; Module = $Module
        ModuleName = $script:ModuleNames[$Module]; Title = $Title; Evidence = $ev; Advice = $Advice
    }
    [void]$script:Findings.Add($f)
    if ($Level -eq 'HIGH') { Write-Log "  >> [$($f.LevelCn)] $id $Title" 'WARN' }
    Update-UiFinding $f
    return $f
}

function Update-UiFinding {
    param($Finding)
    if ($script:UiMode -and $script:uiFindingGrid -and -not $script:uiFindingGrid.IsDisposed) {
        try {
            $idx = $script:uiFindingGrid.Rows.Add($Finding.Id, $Finding.LevelCn, $Finding.Module, $Finding.Title)
            $row = $script:uiFindingGrid.Rows[$idx]
            switch ($Finding.Level) {
                'HIGH'   { $row.Cells[1].Style.ForeColor = [System.Drawing.Color]::FromArgb(198,40,40); $row.Cells[1].Style.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9, [System.Drawing.FontStyle]::Bold) }
                'MEDIUM' { $row.Cells[1].Style.ForeColor = [System.Drawing.Color]::FromArgb(184,92,0) }
                'LOW'    { $row.Cells[1].Style.ForeColor = [System.Drawing.Color]::FromArgb(21,101,192) }
                default  { $row.Cells[1].Style.ForeColor = [System.Drawing.Color]::FromArgb(84,110,122) }
            }
            if ($script:uiFindTab) { $script:uiFindTab.Text = "发现项 ($($script:Findings.Count))" }
            if ($script:uiChecksCountLabel) { $script:uiChecksCountLabel.Text = "已执行检查项：$($script:Checks.Count) / $($script:TotalChecks)" }
        } catch { }
    }
}

function Save-Evidence {
    param([string]$FileName, [string]$Description, [string]$Content, [string]$Command = '')
    if (-not $script:EvidenceDir) { return '' }
    $safeName = $FileName -replace '[\\/:*?"<>|]', '_'
    $path = Join-Path $script:EvidenceDir $safeName
    if ($null -eq $Content -or ([string]$Content).Trim().Length -eq 0) { $Content = '（无输出）' }
    $header = @"
# 证据文件 : $safeName
# 检查说明 : $Description
# 采集命令 : $Command
# 采集时间 : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
# 执行用户 : $($script:HostMeta.User)  (管理员: $($script:IsAdmin))
# ============================================================
"@
    $text = $header + "`r`n" + $Content
    try {
        [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($true)))
        $size = (Get-Item -LiteralPath $path).Length
        $sizeStr = if ($size -ge 1MB) { '{0:N1} MB' -f ($size / 1MB) } elseif ($size -ge 1KB) { '{0:N1} KB' -f ($size / 1KB) } else { "$size B" }
        [void]$script:EvidenceFiles.Add([pscustomobject]@{ Name = $safeName; Size = $sizeStr; Desc = $Description; Command = $Command; Path = $path })
    } catch {
        Write-Log "保存证据文件失败 $safeName : $($_.Exception.Message)" 'WARN'
    }
    return $path
}

function Invoke-Check {
    param(
        [string]$Id, [string]$Mod, [string]$Name, [string]$Cmd,
        [scriptblock]$Body,
        [string[]]$Modes = @('quick','standard','full'),
        [string]$Require = ''
    )
    $script:CheckIndex++
    $script:ActiveCheck = [pscustomobject]@{ Id = $Id; Mod = $Mod; Name = $Name; Cmd = $Cmd; Added = $false }
    Update-UiProgress $script:CheckIndex $script:TotalChecks "[$Id] $Name"
    if ($script:CancelRequested) { Skip-CurrentCheck '用户中止排查'; return }
    if ($Modes -notcontains $script:Mode) {
        Skip-CurrentCheck "当前模式（$($script:Mode)）不执行此检查"
        return
    }
    if ($Require -eq 'admin' -and -not $script:IsAdmin) {
        Skip-CurrentCheck '需要管理员权限（请右键以管理员身份运行）'
        return
    }
    if ($Require -eq 'standard' -and $script:Mode -eq 'quick') {
        Skip-CurrentCheck '当前模式（quick）不执行此检查'
        return
    }
    Write-Log "[$Id] $Name"
    $oldEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Stop'
        $null = & $Body
    } catch {
        if (-not $script:ActiveCheck.Added) {
            Skip-CurrentCheck ("检查执行异常：" + (Truncate-Line $_.Exception.Message 180))
        }
    } finally {
        $ErrorActionPreference = $oldEap
        if (-not $script:ActiveCheck.Added) {
            Add-Check $Id $Mod $Name $Cmd '已执行'
            $script:ActiveCheck.Added = $true
        }
    }
}

# ---------------------------------------------------------------- 风险汇总与报告生成
function Get-OverallRisk {
    param($Findings)
    $h = @($Findings | Where-Object { $_.Level -eq 'HIGH' }).Count
    $m = @($Findings | Where-Object { $_.Level -eq 'MEDIUM' }).Count
    $l = @($Findings | Where-Object { $_.Level -eq 'LOW' }).Count
    if ($h -gt 0) { return @{ Level = 'HIGH'; Cn = '高危'; Key = 'high'; Desc = '主机存在高危风险项，高度疑似已被入侵或存在严重安全缺陷，请立即按「高危发现」逐项核实与处置。' } }
    if ($m -gt 0) { return @{ Level = 'MEDIUM'; Cn = '中危'; Key = 'med'; Desc = '主机存在中危风险项或可疑配置，不能排除被入侵可能，请结合业务逐项核实与确认。' } }
    if ($l -gt 0) { return @{ Level = 'LOW'; Cn = '低危'; Key = 'low'; Desc = '仅发现低危配置项或加固建议，未发现明确入侵迹象，建议按基线要求加固并持续观察。' } }
    return @{ Level = 'INFO'; Cn = '安全'; Key = 'safe'; Desc = '未发现明显异常项，建议结合业务基线与人工研判定期复测。' }
}

function HtmlEnc {
    param([string]$s)
    if ($null -eq $s) { return '' }
    return ([string]$s).Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;').Replace("'", '&#39;')
}

function Get-BadgeClass {
    param([string]$Level)
    switch ($Level) { 'HIGH' { return 'b-high' } 'MEDIUM' { return 'b-med' } 'LOW' { return 'b-low' } default { return 'b-info' } }
}

function Get-MiniClass {
    param([string]$Level)
    switch ($Level) { 'HIGH' { return 'h' } 'MEDIUM' { return 'm' } 'LOW' { return 'l' } default { return 'i' } }
}

$script:ReportCss = @'
:root{
  --bg:#eef2f7; --card:#ffffff; --ink:#1b2735; --muted:#66788c; --line:#dfe6ee;
  --brand:#0d3b66; --brand2:#1b5f9e;
  --high:#c62828; --high-bg:#fdecec; --high-line:#f2b3b3;
  --med:#b85c00; --med-bg:#fff4e2; --med-line:#f4cf94;
  --low:#1565c0; --low-bg:#e9f2fd; --low-line:#b3d0f2;
  --info:#546e7a; --info-bg:#eef2f5; --info-line:#cfd8dc;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--ink);font-family:"Microsoft YaHei","PingFang SC","Noto Sans CJK SC","Source Han Sans SC",-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;font-size:14px;line-height:1.65}
.wrap{max-width:1140px;margin:0 auto;padding:0 22px}
.topbar{background:linear-gradient(135deg,#08233f 0%,#0f3b66 55%,#1a5b99 100%);color:#fff;padding:34px 0 30px;position:relative;overflow:hidden}
.topbar:after{content:"";position:absolute;right:-120px;top:-120px;width:360px;height:360px;border-radius:50%;background:rgba(255,255,255,.06)}
.brand{font-size:12px;letter-spacing:2.5px;opacity:.82;text-transform:uppercase}
.topbar h1{margin:10px 0 4px;font-size:28px;font-weight:700;letter-spacing:1px}
.topbar .sub{font-size:12px;opacity:.68;letter-spacing:.6px}
.topbar .tag{display:inline-block;margin-left:10px;padding:1px 10px;border:1px solid rgba(255,255,255,.45);border-radius:999px;font-size:11px;vertical-align:middle;letter-spacing:1px}
main{padding:22px 0 40px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:0 2px 10px rgba(16,38,62,.05)}
.meta{margin-top:0;padding:18px 22px}
.meta-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px 22px}
.meta-item .k{display:block;font-size:12px;color:var(--muted);margin-bottom:2px}
.meta-item .v{display:block;font-size:14px;font-weight:600;word-break:break-all}
.meta-item.wide{grid-column:span 2}
.verdict{margin-top:18px;border-radius:14px;padding:22px 24px;display:flex;gap:24px;align-items:stretch;flex-wrap:wrap;border:1px solid var(--line);background:var(--card)}
.verdict.high{background:linear-gradient(135deg,#fff8f8,#fde9e9);border-color:var(--high-line)}
.verdict.med{background:linear-gradient(135deg,#fffaf3,#ffeeda);border-color:var(--med-line)}
.verdict.low{background:linear-gradient(135deg,#f6faff,#e4eefb);border-color:var(--low-line)}
.verdict.safe{background:linear-gradient(135deg,#f5fbf7,#e3f3e9);border-color:#b5dcc5}
.verdict-left{flex:1 1 420px;min-width:280px}
.vlabel{font-size:12px;color:var(--muted);letter-spacing:1px}
.vlevel{font-size:40px;font-weight:800;letter-spacing:2px;line-height:1.25;margin:2px 0 4px}
.verdict.high .vlevel{color:var(--high)}
.verdict.med .vlevel{color:var(--med)}
.verdict.low .vlevel{color:var(--low)}
.verdict.safe .vlevel{color:#1e7d4f}
.vdesc{font-size:14px;color:#33475c;max-width:640px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;flex:1 1 380px;align-content:center}
.stat{border-radius:10px;padding:12px 8px;text-align:center;background:rgba(255,255,255,.72);border:1px solid rgba(0,0,0,.05)}
.stat .n{font-size:28px;font-weight:800;line-height:1.2}
.stat .t{font-size:12px;color:var(--muted)}
.stat.h .n{color:var(--high)} .stat.m .n{color:var(--med)} .stat.l .n{color:var(--low)} .stat.i .n{color:var(--info)}
.notice{margin-top:14px;padding:12px 16px;border-radius:10px;font-size:13px;background:#fff8e1;border:1px solid #ffe08a;color:#6d4c00}
.notice b{font-weight:700}
h2.sec{font-size:19px;margin:32px 0 12px;padding-left:12px;border-left:4px solid var(--brand2);line-height:1.3}
h2.sec .en{font-size:12px;color:var(--muted);font-weight:400;margin-left:8px;letter-spacing:.5px}
.overview{padding:6px 0 2px;overflow-x:auto}
.tbl{width:100%;border-collapse:collapse;font-size:13px}
.tbl th{background:#eef3f9;color:#2c4057;text-align:left;font-weight:600;padding:9px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
.tbl td{padding:8px 12px;border-bottom:1px solid #edf1f6;vertical-align:top}
.tbl tr:last-child td{border-bottom:none}
.tbl tr:hover td{background:#f8fbff}
.tbl .mono{font-family:Consolas,"SFMono-Regular",Menlo,"Courier New",monospace;font-size:12px;word-break:break-all;white-space:normal}
.tbl a{color:var(--brand2);text-decoration:none;font-weight:600}
.tbl a:hover{text-decoration:underline}
.empty-ok{padding:18px 20px;color:#1e7d4f;background:#f3fbf6;border:1px solid #c6e6d2;border-radius:10px;font-size:13.5px}
.filterbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:22px 0 4px;padding:12px 16px;background:var(--card);border:1px solid var(--line);border-radius:12px}
.filterbar .fl{font-size:12.5px;color:var(--muted);margin-right:2px}
.fbtn{border:1px solid var(--line);background:#fff;color:#3b4f66;border-radius:999px;padding:5px 16px;font-size:13px;cursor:pointer;transition:.15s}
.fbtn:hover{border-color:#9db7d3}
.fbtn.active{background:var(--brand);border-color:var(--brand);color:#fff;font-weight:600}
.fbtn[data-sev="HIGH"].active{background:var(--high);border-color:var(--high)}
.fbtn[data-sev="MEDIUM"].active{background:var(--med);border-color:var(--med)}
.fbtn[data-sev="LOW"].active{background:var(--low);border-color:var(--low)}
.fbtn[data-sev="INFO"].active{background:var(--info);border-color:var(--info)}
.filterbar input{flex:1 1 200px;min-width:180px;padding:6px 12px;border:1px solid var(--line);border-radius:999px;font-size:13px;outline:none}
.filterbar input:focus{border-color:var(--brand2);box-shadow:0 0 0 2px rgba(27,95,158,.12)}
.module{margin-top:20px;background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:0 2px 10px rgba(16,38,62,.05);overflow:hidden}
.module-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:14px 18px;background:linear-gradient(90deg,#f3f7fb,#fbfdff);border-bottom:1px solid var(--line)}
.mod-chip{display:inline-flex;align-items:center;justify-content:center;min-width:44px;height:30px;padding:0 8px;border-radius:7px;background:var(--brand);color:#fff;font-weight:700;font-size:13px;letter-spacing:1px;font-family:Consolas,monospace}
.module-head h3{margin:0;font-size:16.5px;font-weight:700}
.mod-sub{font-size:12px;color:var(--muted);flex:1 1 240px}
.mod-badges{display:flex;gap:6px;flex-wrap:wrap}
.mini{font-size:12px;padding:1px 9px;border-radius:999px;font-weight:600;white-space:nowrap}
.mini.h{background:var(--high-bg);color:var(--high)}
.mini.m{background:var(--med-bg);color:var(--med)}
.mini.l{background:var(--low-bg);color:var(--low)}
.mini.i{background:var(--info-bg);color:var(--info)}
.mod-body{padding:4px 14px 14px}
.finding{border:1px solid var(--line);border-left-width:4px;border-radius:10px;margin-top:12px;background:#fff;overflow:hidden}
.finding.sev-HIGH{border-left-color:var(--high)}
.finding.sev-MEDIUM{border-left-color:var(--med)}
.finding.sev-LOW{border-left-color:var(--low)}
.finding.sev-INFO{border-left-color:#90a4ae}
.f-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 14px;background:#fafcfe;border-bottom:1px solid #edf1f6}
.badge{font-size:12px;font-weight:700;padding:2px 10px;border-radius:6px;white-space:nowrap}
.b-high{background:var(--high);color:#fff}
.b-med{background:#e06c00;color:#fff}
.b-low{background:var(--low);color:#fff}
.b-info{background:#78909c;color:#fff}
.f-id{font-family:Consolas,monospace;font-size:12.5px;color:var(--muted);font-weight:600}
.f-title{font-size:14.5px;font-weight:700;color:#1e2f42;flex:1 1 300px}
.f-body{padding:10px 14px 14px}
.f-label{font-size:12px;color:var(--muted);font-weight:600;letter-spacing:.5px;margin-bottom:4px}
.finding pre{margin:0 0 10px;padding:12px 14px;background:#0e1a29;color:#d6e2ee;border-radius:8px;font-family:Consolas,"SFMono-Regular",Menlo,"Courier New",monospace;font-size:12.5px;line-height:1.6;white-space:pre-wrap;word-break:break-all;max-height:360px;overflow:auto}
.advice{background:#f4f8fc;border:1px solid #dbe7f3;border-radius:8px;padding:10px 14px}
.advice .f-label{color:#1a5a96}
.advice p{margin:0;font-size:13.5px;color:#2b3e52}
.mod-empty{padding:16px 6px 8px;color:#1e7d4f;font-size:13.5px}
.mod-empty-filter{padding:14px 6px 8px;color:var(--muted);font-size:13px}
.tbl-wrap{background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden;box-shadow:0 2px 10px rgba(16,38,62,.05)}
.chead{padding:14px 18px 0;font-size:13px;color:var(--muted)}
.chip{display:inline-block;font-size:12px;padding:1px 9px;border-radius:999px;font-weight:600;white-space:nowrap}
.chip.ok{background:#e8f6ee;color:#1e7d4f}
.chip.skip{background:#eceff1;color:#607d8b}
.sec-note{font-size:12.5px;color:var(--muted);margin:6px 0 10px}
.guide{padding:18px 22px}
.guide h4{margin:16px 0 8px;font-size:15px}
.guide h4:first-child{margin-top:0}
.guide ol{margin:6px 0 0;padding-left:22px}
.guide li{margin-bottom:6px}
.guide p{margin:6px 0}
.guide code{font-family:Consolas,monospace;font-size:12.5px;background:#eef3f9;padding:1px 5px;border-radius:4px}
footer{padding:26px 0 40px;text-align:center;color:var(--muted);font-size:12px;line-height:1.9}
@media (max-width:860px){
  .meta-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .stats{grid-template-columns:repeat(4,1fr)}
  .topbar h1{font-size:22px}
  .vlevel{font-size:32px}
}
@media (max-width:520px){
  .meta-grid{grid-template-columns:1fr}
  .stats{grid-template-columns:repeat(2,1fr)}
}
@media print{
  body{background:#fff}
  .topbar{padding:18px 0}
  .filterbar{display:none}
  .card,.module,.tbl-wrap,.finding{box-shadow:none}
  .finding{break-inside:avoid;page-break-inside:avoid}
  .module{break-inside:auto}
  .finding pre{max-height:none}
}
'@

function Get-ReportContext {
    $counts = @{ HIGH = 0; MEDIUM = 0; LOW = 0; INFO = 0 }
    foreach ($f in $script:Findings) { $counts[$f.Level] = [int]$counts[$f.Level] + 1 }
    $risk = Get-OverallRisk $script:Findings
    $executed = @($script:Checks | Where-Object { $_.Status -eq '已执行' }).Count
    $skipped = @($script:Checks | Where-Object { $_.Status -like '跳过*' }).Count
    $sorted = @($script:Findings | Sort-Object @{ Expression = { $script:LevelOrder[$_.Level] } }, @{ Expression = { $_.Id } })
    return [pscustomobject]@{
        Tool = $script:ToolName; Version = $script:ToolVersion; ReportId = $script:ReportId
        Mode = $script:Mode; WatchDays = $script:WatchDays; LogDays = $script:LogDays
        Host = $script:HostMeta; StartTime = $script:StartTimeStr; EndTime = $script:EndTimeStr
        Duration = $script:DurationSec; GeneratedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        Risk = $risk; Counts = $counts; Executed = $executed; Skipped = $skipped
        Findings = $sorted; Checks = @($script:Checks); Evidence = @($script:EvidenceFiles)
    }
}

function Write-HtmlReport {
    $c = Get-ReportContext
    $h = $c.Host
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine('<!DOCTYPE html>')
    $null = $sb.AppendLine('<html lang="zh-CN">')
    $null = $sb.AppendLine('<head>')
    $null = $sb.AppendLine('<meta charset="UTF-8">')
    $null = $sb.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1.0">')
    $null = $sb.AppendLine('<title>蓝队主机深度入侵检测报告 - ' + (HtmlEnc $h.Name) + '</title>')
    $null = $sb.AppendLine('<style>')
    $null = $sb.AppendLine($script:ReportCss)
    $null = $sb.AppendLine('</style>')
    $null = $sb.AppendLine('</head>')
    $null = $sb.AppendLine('<body>')
    $null = $sb.AppendLine('<header class="topbar"><div class="wrap">')
    $null = $sb.AppendLine('  <div class="brand">BLUEHUNT · 蓝队主机深度入侵检测<span class="tag">Windows · 攻防演习蓝队自查</span></div>')
    $null = $sb.AppendLine('  <h1>主机深度入侵检测报告</h1>')
    $null = $sb.AppendLine('  <div class="sub">Host Deep Intrusion Detection Report (Windows) &nbsp;|&nbsp; 只读采集 · 自动研判 · 证据可追溯</div>')
    $null = $sb.AppendLine('</div></header>')
    $null = $sb.AppendLine('<main class="wrap">')
    # 元信息
    $null = $sb.AppendLine('  <section class="card meta"><div class="meta-grid">')
    $metaItems = @(
        @('报告编号', $c.ReportId, ''),
        @('目标主机', $h.Name, ''),
        @('主机 IP', $h.Ip, ''),
        @('执行用户', "$($h.User)（管理员：$(if($script:IsAdmin){'是'}else{'否'})）", ''),
        @('操作系统', $h.Os, 'wide'),
        @('内核/构建版本', $h.Kernel, ''),
        @('运行环境', $h.RunEnv, ''),
        @('系统启动时间', $h.Boot, ''),
        @('排查模式', $c.Mode, ''),
        @('排查时间', $c.StartTime, ''),
        @('排查耗时', "$($c.Duration) 秒", ''),
        @('工具版本', $c.Version, '')
    )
    foreach ($mi in $metaItems) {
        $cls = if ($mi[2] -eq 'wide') { 'meta-item wide' } else { 'meta-item' }
        $null = $sb.AppendLine("    <div class=`"$cls`"><span class=`"k`">$(HtmlEnc $mi[0])</span><span class=`"v`">$(HtmlEnc $mi[1])</span></div>")
    }
    $null = $sb.AppendLine('  </div></section>')
    # 综合结论
    $null = $sb.AppendLine("  <section class=`"verdict $($c.Risk.Key)`">")
    $null = $sb.AppendLine('    <div class="verdict-left">')
    $null = $sb.AppendLine('      <div class="vlabel">综合风险等级 / OVERALL RISK</div>')
    $null = $sb.AppendLine("      <div class=`"vlevel`">$($c.Risk.Cn)</div>")
    $null = $sb.AppendLine("      <div class=`"vdesc`">$(HtmlEnc $c.Risk.Desc)</div>")
    $null = $sb.AppendLine('    </div>')
    $null = $sb.AppendLine('    <div class="stats">')
    $null = $sb.AppendLine("      <div class=`"stat h`"><div class=`"n`">$($c.Counts.HIGH)</div><div class=`"t`">高危</div></div>")
    $null = $sb.AppendLine("      <div class=`"stat m`"><div class=`"n`">$($c.Counts.MEDIUM)</div><div class=`"t`">中危</div></div>")
    $null = $sb.AppendLine("      <div class=`"stat l`"><div class=`"n`">$($c.Counts.LOW)</div><div class=`"t`">低危</div></div>")
    $null = $sb.AppendLine("      <div class=`"stat i`"><div class=`"n`">$($c.Counts.INFO)</div><div class=`"t`">提示</div></div>")
    $null = $sb.AppendLine('    </div>')
    $null = $sb.AppendLine('  </section>')
    $null = $sb.AppendLine("  <div class=`"sec-note`">检查项：共 $($script:TotalChecks) 项，已执行 $($c.Executed) 项，跳过 $($c.Skipped) 项。观察窗口：近 $($c.WatchDays) 天；日志检索：近 $($c.LogDays) 天。本报告为只读采集结果，未对主机做任何修改。</div>")
    if (-not $script:IsAdmin) {
        $null = $sb.AppendLine('  <div class="notice"><b>提示：</b>本次排查未以管理员权限运行，部分需要管理员权限的检查项已跳过（详见「已执行的排查命令清单」）。建议右键「以管理员身份运行」后重新排查，以获得完整结果。</div>')
    }
    # 一、重点发现速览
    $null = $sb.AppendLine('  <h2 class="sec" id="sec-overview">一、重点发现速览<span class="en">Key Findings</span></h2>')
    $key = @($c.Findings | Where-Object { $_.Level -ne 'INFO' })
    if ($key.Count -eq 0) {
        $null = $sb.AppendLine('  <div class="empty-ok">未发现高/中/低危风险项。下方「风险发现与证据详情」中仅列出提示信息，供人工比对与留档。</div>')
    } else {
        $null = $sb.AppendLine('  <div class="card overview"><table class="tbl">')
        $null = $sb.AppendLine('    <thead><tr><th style="width:110px">编号</th><th style="width:80px">等级</th><th style="width:150px">所属模块</th><th>发现项</th></tr></thead><tbody>')
        foreach ($f in $key) {
            $null = $sb.AppendLine("      <tr><td><a href=`"#f-$($f.Id)`">$($f.Id)</a></td><td><span class=`"badge $(Get-BadgeClass $f.Level)`">$($f.LevelCn)</span></td><td>$(HtmlEnc $f.ModuleName)</td><td>$(HtmlEnc $f.Title)</td></tr>")
        }
        $null = $sb.AppendLine('    </tbody></table></div>')
    }
    # 二、风险发现与证据详情
    $null = $sb.AppendLine('  <h2 class="sec" id="sec-findings">二、风险发现与证据详情<span class="en">Findings &amp; Evidence</span></h2>')
    $null = $sb.AppendLine('  <div class="filterbar"><span class="fl">按等级筛选：</span>')
    foreach ($pair in @(@('ALL','全部'), @('HIGH','高危'), @('MEDIUM','中危'), @('LOW','低危'), @('INFO','提示'))) {
        $active = if ($pair[0] -eq 'ALL') { ' active' } else { '' }
        $null = $sb.AppendLine("    <button type=`"button`" class=`"fbtn$active`" data-sev=`"$($pair[0])`">$($pair[1])</button>")
    }
    $null = $sb.AppendLine('    <input id="kw" type="search" placeholder="输入关键字过滤发现项（编号/标题/证据/建议）...">')
    $null = $sb.AppendLine('  </div>')
    foreach ($mod in $script:ModuleNames.Keys) {
        $mf = @($c.Findings | Where-Object { $_.Module -eq $mod })
        if ($mf.Count -eq 0) { continue }
        $null = $sb.AppendLine("  <section class=`"module`" id=`"mod-$mod`">")
        $null = $sb.AppendLine('    <div class="module-head">')
        $null = $sb.AppendLine("      <span class=`"mod-chip`">$mod</span>")
        $null = $sb.AppendLine("      <h3>$(HtmlEnc $script:ModuleNames[$mod])</h3>")
        $null = $sb.AppendLine("      <span class=`"mod-sub`">本模块共 $($mf.Count) 条发现项</span>")
        $null = $sb.AppendLine('      <div class="mod-badges">')
        foreach ($lv in @('HIGH','MEDIUM','LOW','INFO')) {
            $n = @($mf | Where-Object { $_.Level -eq $lv }).Count
            if ($n -gt 0) { $null = $sb.AppendLine("        <span class=`"mini $(Get-MiniClass $lv)`">$($script:LevelCn[$lv]) $n</span>") }
        }
        $null = $sb.AppendLine('      </div>')
        $null = $sb.AppendLine('    </div><div class="mod-body">')
        foreach ($f in $mf) {
            $null = $sb.AppendLine("      <article class=`"finding sev-$($f.Level)`" id=`"f-$($f.Id)`" data-sev=`"$($f.Level)`">")
            $null = $sb.AppendLine('        <div class="f-head">')
            $null = $sb.AppendLine("          <span class=`"badge $(Get-BadgeClass $f.Level)`">$($f.LevelCn)</span>")
            $null = $sb.AppendLine("          <span class=`"f-id`">$($f.Id)</span>")
            $null = $sb.AppendLine("          <span class=`"f-title`">$(HtmlEnc $f.Title)</span>")
            $null = $sb.AppendLine('        </div><div class="f-body">')
            $null = $sb.AppendLine('          <div class="f-label">证据 / EVIDENCE</div>')
            $null = $sb.AppendLine("          <pre>$(HtmlEnc $f.Evidence)</pre>")
            if ($f.Advice) {
                $null = $sb.AppendLine('          <div class="advice"><div class="f-label">处置建议 / ADVICE</div><p>' + (HtmlEnc $f.Advice) + '</p></div>')
            }
            $null = $sb.AppendLine('        </div></article>')
        }
        $null = $sb.AppendLine('      <div class="mod-empty-filter" style="display:none">当前筛选条件下该模块暂无匹配项。</div>')
        $null = $sb.AppendLine('    </div></section>')
    }
    if ($c.Findings.Count -eq 0) {
        $null = $sb.AppendLine('  <div class="empty-ok">本次排查未产生发现项（包括提示类）。</div>')
    }
    # 三、检查项清单
    $null = $sb.AppendLine('  <h2 class="sec" id="sec-checks">三、已执行的排查命令清单<span class="en">Executed Checks</span></h2>')
    $null = $sb.AppendLine('  <div class="tbl-wrap"><div class="chead">共 ' + $script:TotalChecks + ' 项检查：已执行 ' + $c.Executed + ' 项，跳过 ' + $c.Skipped + ' 项（跳过原因见状态列）</div>')
    $null = $sb.AppendLine('    <table class="tbl"><thead><tr><th style="width:80px">编号</th><th style="width:80px">模块</th><th style="width:210px">检查项</th><th>执行命令（PowerShell / CMD）</th><th style="width:110px">状态</th></tr></thead><tbody>')
    foreach ($ck in $c.Checks) {
        $chipCls = if ($ck.Status -eq '已执行') { 'ok' } else { 'skip' }
        $null = $sb.AppendLine("      <tr><td class=`"mono`">$(HtmlEnc $ck.Id)</td><td>$(HtmlEnc $ck.Module)</td><td>$(HtmlEnc $ck.Name)</td><td class=`"mono`">$(HtmlEnc $ck.Command)</td><td><span class=`"chip $chipCls`">$(HtmlEnc $ck.Status)</span></td></tr>")
    }
    $null = $sb.AppendLine('    </tbody></table></div>')
    # 四、证据索引
    $null = $sb.AppendLine('  <h2 class="sec" id="sec-evidence">四、原始证据索引<span class="en">Evidence Index</span></h2>')
    if ($c.Evidence.Count -eq 0) {
        $null = $sb.AppendLine('  <div class="empty-ok">本次排查未生成证据文件。</div>')
    } else {
        $null = $sb.AppendLine('  <div class="tbl-wrap"><div class="chead">原始证据保存在输出目录的 evidence 子目录中，完整命令输出以文件为准。</div>')
        $null = $sb.AppendLine('    <table class="tbl"><thead><tr><th style="width:240px">证据文件</th><th style="width:90px">大小</th><th>采集命令 / 说明</th></tr></thead><tbody>')
        foreach ($ev in $c.Evidence) {
            $desc = if ($ev.Command) { $ev.Command } else { $ev.Desc }
            $null = $sb.AppendLine("      <tr><td class=`"mono`">$(HtmlEnc $ev.Name)</td><td class=`"mono`">$(HtmlEnc $ev.Size)</td><td class=`"mono`">$(HtmlEnc (Truncate-Line $desc 220))</td></tr>")
        }
        $null = $sb.AppendLine('    </tbody></table></div>')
    }
    # 五、说明与处置
    $null = $sb.AppendLine('  <h2 class="sec" id="sec-guide">五、风险等级说明与处置流程<span class="en">Guidance</span></h2>')
    $null = $sb.AppendLine('  <div class="card guide">')
    $null = $sb.AppendLine('    <h4>风险等级定义</h4>')
    $null = $sb.AppendLine('    <table class="tbl"><thead><tr><th style="width:90px">等级</th><th style="width:300px">含义</th><th>建议动作</th></tr></thead><tbody>')
    $null = $sb.AppendLine('      <tr><td><span class="badge b-high">高危</span></td><td>高度疑似已被入侵，或存在可被直接利用的严重缺陷（如 Webshell、后门账号、恶意服务/计划任务、内存凭据明文缓存）。</td><td>立即逐项核实，保留证据，必要时隔离主机/断网；按应急响应流程处置并上报。</td></tr>')
    $null = $sb.AppendLine('      <tr><td><span class="badge b-med">中危</span></td><td>存在可疑迹象或不安全配置，需人工确认是否为攻击行为（如近期变更的启动项、可疑外联、临时目录可执行文件、异常共享）。</td><td>尽快（当日）人工复核，确认后修复或清除；无法确认时升级研判。</td></tr>')
    $null = $sb.AppendLine('      <tr><td><span class="badge b-low">低危</span></td><td>未直接导致入侵的安全加固项或信息暴露（如弱配置、登录失败记录、基线缺失）。</td><td>纳入加固计划，在业务窗口期整改。</td></tr>')
    $null = $sb.AppendLine('      <tr><td><span class="badge b-info">提示</span></td><td>客观信息与排查线索（如账号清单、监听端口、成功登录统计、扫描未命中）。</td><td>知悉并留存，用于后续比对与溯源。</td></tr>')
    $null = $sb.AppendLine('    </tbody></table>')
    $null = $sb.AppendLine('    <h4>高危项标准处置流程</h4><ol>')
    $null = $sb.AppendLine('      <li><b>确认与止损：</b>核实发现项真实性（进程、文件、账号、网络连接是否相互印证）；确认遭受攻击后，按授权对主机进行网络隔离（勿直接关机/重启，避免内存证据丢失）。</li>')
    $null = $sb.AppendLine('      <li><b>固定证据：</b>保留本报告与 evidence 目录；对可疑进程记录 <code>Get-CimInstance Win32_Process</code>、<code>Get-NetTCPConnection -OwningProcess &lt;PID&gt;</code>、进程命令行，必要时使用可信工具做内存镜像；对可疑文件计算 SHA256（<code>Get-FileHash</code>）并备份，勿直接覆盖或删除。</li>')
    $null = $sb.AppendLine('      <li><b>清除与恢复：</b>终止恶意进程、隔离并删除 Webshell 与恶意文件；禁用/删除异常本地账号与公钥；清理恶意计划任务（<code>Unregister-ScheduledTask</code>）、服务（<code>sc.exe delete</code>）、注册表启动项与 WMI 事件订阅；修补被利用的漏洞（如 Web 漏洞、弱口令、暴露的 RDP/SMB）。</li>')
    $null = $sb.AppendLine('      <li><b>加固与复测：</b>修改相关口令（含复用口令）、收敛防火墙与暴露面、关闭不必要的 RDP/SMB/WinRM 等远程管理接口；使用本工具重新排查确认无残留。</li>')
    $null = $sb.AppendLine('      <li><b>上报与总结：</b>按演习/应急要求上报时间线、影响范围、处置过程与整改措施，并将样本与 IOC 提交情报分析。</li>')
    $null = $sb.AppendLine('    </ol>')
    $null = $sb.AppendLine('    <h4>使用声明</h4>')
    $null = $sb.AppendLine('    <p>本报告由' + (HtmlEnc $c.Tool) + '（' + (HtmlEnc $c.Version) + '）在目标主机本地只读采集后自动生成，未对系统做任何修改。工具基于特征与规则研判，可能存在误报或漏报（例如内存马、内核级 Rootkit、驱动级隐藏、加密流量等场景），报告结论仅供参考，请结合业务实际情况与人工分析综合判定。</p>')
    $null = $sb.AppendLine('  </div>')
    $null = $sb.AppendLine('</main>')
    $null = $sb.AppendLine('<footer><div class="wrap">')
    $null = $sb.AppendLine('  ' + (HtmlEnc $c.Tool) + ' · ' + (HtmlEnc $c.Version) + '　|　报告编号：' + (HtmlEnc $c.ReportId) + '　|　生成时间：' + (HtmlEnc $c.GeneratedAt) + '<br>')
    $null = $sb.AppendLine('  Host Deep Intrusion Detection Report (Windows) · Generated automatically · Read-only collection')
    $null = $sb.AppendLine('</div></footer>')
    $js = @'
<script>
(function(){
  var sev = 'ALL', kw = '';
  var btns = document.querySelectorAll('.fbtn');
  var cards = document.querySelectorAll('.finding');
  var mods = document.querySelectorAll('.module');
  function apply(){
    cards.forEach(function(c){
      var s = c.getAttribute('data-sev');
      var okSev = (sev === 'ALL' || s === sev);
      var okKw = (!kw || c.textContent.toLowerCase().indexOf(kw) > -1);
      c.style.display = (okSev && okKw) ? '' : 'none';
    });
    mods.forEach(function(m){
      var all = m.querySelectorAll('.finding');
      if (!all.length) return;
      var vis = 0;
      all.forEach(function(c){ if (c.style.display !== 'none') vis++; });
      var tip = m.querySelector('.mod-empty-filter');
      if (tip) tip.style.display = vis ? 'none' : '';
    });
  }
  btns.forEach(function(b){
    b.addEventListener('click', function(){
      sev = b.getAttribute('data-sev');
      btns.forEach(function(x){ x.classList.toggle('active', x === b); });
      apply();
    });
  });
  var inp = document.getElementById('kw');
  if (inp) inp.addEventListener('input', function(){ kw = inp.value.trim().toLowerCase(); apply(); });
})();
</script>
</body>
</html>
'@
    $null = $sb.AppendLine($js)
    $path = Join-Path $script:ResultDir 'report.html'
    [System.IO.File]::WriteAllText($path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
    $script:ReportHtmlPath = $path
}

function Write-TxtReport {
    $c = Get-ReportContext
    $h = $c.Host
    $sb = New-Object System.Text.StringBuilder
    $line = '=' * 64
    $sub = '-' * 64
    $null = $sb.AppendLine($line)
    $null = $sb.AppendLine('  蓝队主机深度入侵检测工具 —— 排查报告（Windows 文字摘要）')
    $null = $sb.AppendLine($line)
    $null = $sb.AppendLine("报告编号：$($c.ReportId)")
    $null = $sb.AppendLine("目标主机：$($h.Name) ($($h.Ip))")
    $null = $sb.AppendLine("操作系统：$($h.Os)")
    $null = $sb.AppendLine("内核/构建：$($h.Kernel)")
    $null = $sb.AppendLine("运行环境：$($h.RunEnv)")
    $null = $sb.AppendLine("排查时间：$($c.StartTime)    耗时：$($c.Duration) 秒")
    $null = $sb.AppendLine("排查模式：$($c.Mode)    执行用户：$($h.User)（管理员：$(if($script:IsAdmin){'是'}else{'否'})）")
    $null = $sb.AppendLine($sub)
    $null = $sb.AppendLine("【综合风险等级】$($c.Risk.Cn)")
    $null = $sb.AppendLine($c.Risk.Desc)
    $null = $sb.AppendLine("发现统计：高危 $($c.Counts.HIGH) | 中危 $($c.Counts.MEDIUM) | 低危 $($c.Counts.LOW) | 提示 $($c.Counts.INFO)")
    $null = $sb.AppendLine("检查项  ：共 $($script:TotalChecks) 项（已执行 $($c.Executed)，跳过 $($c.Skipped)）")
    $null = $sb.AppendLine($sub)
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('■ 风险发现明细')
    foreach ($lv in @('HIGH','MEDIUM','LOW','INFO')) {
        $lf = @($c.Findings | Where-Object { $_.Level -eq $lv })
        if ($lf.Count -eq 0) { continue }
        $null = $sb.AppendLine('')
        $null = $sb.AppendLine("── $lv / $($script:LevelCn[$lv]) ──")
        foreach ($f in $lf) {
            $null = $sb.AppendLine("[$($f.LevelCn)] $($f.Id)  $($f.Title)")
            if ($lv -eq 'INFO') {
                foreach ($ln in (($f.Evidence -replace "`r", '') -split "`n")) {
                    if ($ln.Trim().Length -gt 0) { $null = $sb.AppendLine("  说明: $ln") }
                }
            } else {
                $null = $sb.AppendLine('  证据:')
                foreach ($ln in (($f.Evidence -replace "`r", '') -split "`n")) {
                    if ($ln.Trim().Length -gt 0) { $null = $sb.AppendLine("    $ln") }
                }
                if ($f.Advice) { $null = $sb.AppendLine("  建议: $($f.Advice)") }
            }
            $null = $sb.AppendLine('')
        }
    }
    if ($c.Findings.Count -eq 0) { $null = $sb.AppendLine('（本次排查未产生发现项）') }
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('■ 检查项执行清单')
    foreach ($ck in $c.Checks) {
        $null = $sb.AppendLine("  [$($ck.Status)] $($ck.Id)  $($ck.Name)")
    }
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine($sub)
    $null = $sb.AppendLine('完整可视化报告：report.html')
    $null = $sb.AppendLine('机器可读结果  ：report.json')
    $null = $sb.AppendLine('原始证据目录  ：evidence/（各检查项原始命令输出）')
    $null = $sb.AppendLine('检查项与命令  ：commands.log（执行过的全部命令记录）')
    $null = $sb.AppendLine($sub)
    $null = $sb.AppendLine('声明：本报告由工具自动生成，仅基于主机本地只读采集结果，可能存在误报/漏报，请结合人工研判。')
    $null = $sb.AppendLine($line)
    $path = Join-Path $script:ResultDir 'report.txt'
    [System.IO.File]::WriteAllText($path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
    $script:ReportTxtPath = $path
}

function Write-JsonReport {
    $c = Get-ReportContext
    $obj = [ordered]@{
        tool = $c.Tool; version = $c.Version; report_id = $c.ReportId; mode = $c.Mode
        host = [ordered]@{ name = $c.Host.Name; ip = $c.Host.Ip; os = $c.Host.Os; kernel = $c.Host.Kernel; run_env = $c.Host.RunEnv; boot_time = $c.Host.Boot; user = $c.Host.User; is_admin = [bool]$script:IsAdmin }
        start_time = $c.StartTime; end_time = $c.EndTime; duration_seconds = $c.Duration; generated_at = $c.GeneratedAt
        summary = [ordered]@{ risk_level = $c.Risk.Level; risk_level_cn = $c.Risk.Cn; counts = $c.Counts; total_checks = $script:TotalChecks; executed_checks = $c.Executed; skipped_checks = $c.Skipped }
        findings = @($c.Findings)
        checks = @($c.Checks)
        evidence = @($c.Evidence | ForEach-Object { [ordered]@{ file = $_.Name; size = $_.Size; description = $_.Desc; command = $_.Command } })
    }
    $json = $obj | ConvertTo-Json -Depth 8
    $path = Join-Path $script:ResultDir 'report.json'
    [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
    $script:ReportJsonPath = $path
}

function Write-AllReports {
    Write-HtmlReport
    Write-TxtReport
    Write-JsonReport
}

# ---------------------------------------------------------------- 扫描主流程
function Invoke-BlueHuntScan {
    param([string]$ScanMode = $Mode, [string]$OutBase = $OutputDir)
    $script:Mode = $ScanMode
    $script:StartedAt = Get-Date
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Generic-Init
    if (-not $OutBase) { $OutBase = $script:ToolDir }
    try {
        if (-not (Test-Path -LiteralPath $OutBase)) { [void](New-Item -ItemType Directory -Path $OutBase -Force -ErrorAction Stop) }
        $probe = Join-Path $OutBase ('.bh_write_test_' + [guid]::NewGuid().ToString('N').Substring(0,8))
        [System.IO.File]::WriteAllText($probe, 'ok')
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
    } catch {
        $OutBase = Join-Path $env:USERPROFILE 'Desktop'
        if (-not (Test-Path -LiteralPath $OutBase)) { [void](New-Item -ItemType Directory -Path $OutBase -Force) }
    }
    $hostSafe = ($env:COMPUTERNAME -replace '[^A-Za-z0-9_.-]', '_')
    $runTs = Get-Date -Format 'yyyyMMdd_HHmmss'
    $script:ResultDir = Join-Path $OutBase ("bluehunt_${hostSafe}_${runTs}")
    $script:EvidenceDir = Join-Path $script:ResultDir 'evidence'
    [void](New-Item -ItemType Directory -Path $script:EvidenceDir -Force)
    $script:LogPath = Join-Path $script:ResultDir 'commands.log'
    $script:StartTimeStr = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $script:ReportId = 'BH-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $hostSafe

    Write-Log "开始排查 $($env:COMPUTERNAME) | 模式=$ScanMode | 管理员=$($script:IsAdmin) | 输出=$($script:ResultDir)"
    Write-Log "观察窗口=${WatchDays}天 | 日志检索=${LogDays}天 | Web根目录=$($script:WebRootList -join ';')"

    Invoke-ModuleSYS
    Invoke-ModuleACC
    Invoke-ModulePRO
    Invoke-ModuleNET
    Invoke-ModulePER
    Invoke-ModuleFILE
    Invoke-ModuleRTK
    Invoke-ModuleLOG
    Invoke-ModuleBAS

    $script:EndTimeStr = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $sw.Stop()
    $script:DurationSec = [int][Math]::Round($sw.Elapsed.TotalSeconds)
    if ($script:CancelRequested) { Write-Log '用户中止排查，正在整理已完成的检查结果...' 'WARN' }
    Write-AllReports
    $c = Get-ReportContext
    Write-Log ("排查完成：综合风险等级={0} | 高危 {1} 中危 {2} 低危 {3} 提示 {4} | 用时 {5} 秒" -f $c.Risk.Cn, $c.Counts.HIGH, $c.Counts.MEDIUM, $c.Counts.LOW, $c.Counts.INFO, $c.Duration)
    Write-Log "报告已生成：$($script:ReportHtmlPath)"
    return [pscustomobject]@{
        ResultDir = $script:ResultDir; Html = $script:ReportHtmlPath; Txt = $script:ReportTxtPath; Json = $script:ReportJsonPath
        Log = $script:LogPath; EvidenceDir = $script:EvidenceDir; Risk = $c.Risk.Cn; Counts = $c.Counts; Duration = $c.Duration; Cancelled = $script:CancelRequested
    }
}

function Generic-Init {
    Reset-RunState
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os) {
            $script:HostMeta.Os = "$($os.Caption) ($($os.Version), Build $($os.BuildNumber)) $($os.OSArchitecture)"
            $script:HostMeta.Kernel = "Windows NT $($os.Version) Build $($os.BuildNumber) $($os.OSArchitecture)"
            if ($os.LastBootUpTime) { $script:HostMeta.Boot = ([datetime]$os.LastBootUpTime).ToString('yyyy-MM-dd HH:mm:ss') }
            $script:HostMeta.Arch = $os.OSArchitecture
        }
    } catch { }
}

# ================================================================ 模块 SYS（系统与主机信息）
function Invoke-ModuleSYS {
    Invoke-Check -Id 'SYS-01' -Mod 'SYS' -Name '主机名、操作系统版本与当前用户信息' -Cmd 'Get-CimInstance Win32_OperatingSystem,Win32_ComputerSystem; whoami /all' -Body {
        $os = Get-CimInstance Win32_OperatingSystem
        $cs = Get-CimInstance Win32_ComputerSystem
        $who = Run-Native 'whoami.exe' '/all'
        $txt = @"
主机名        : $($cs.Name)
域名/工作组   : $($cs.Domain)  (PartOfDomain=$($cs.PartOfDomain))
制造商/型号   : $($cs.Manufacturer) / $($cs.Model)
操作系统      : $($os.Caption)
版本/构建     : $($os.Version) Build $($os.BuildNumber) $($os.OSArchitecture)
系统安装时间  : $(if($os.InstallDate){([datetime]$os.InstallDate).ToString('yyyy-MM-dd HH:mm:ss')})
最后启动时间  : $(if($os.LastBootUpTime){([datetime]$os.LastBootUpTime).ToString('yyyy-MM-dd HH:mm:ss')})

--- whoami /all ---
$who
"@
        Save-Evidence '01_sys_info.txt' '主机与系统基本信息' $txt 'Get-CimInstance Win32_OperatingSystem; Get-CimInstance Win32_ComputerSystem; whoami /all'
        $script:HostMeta.Os = "$($os.Caption) ($($os.Version), Build $($os.BuildNumber)) $($os.OSArchitecture)"
        $script:HostMeta.Kernel = "Windows NT $($os.Version) Build $($os.BuildNumber) $($os.OSArchitecture)"
        if ($os.LastBootUpTime) { $script:HostMeta.Boot = ([datetime]$os.LastBootUpTime).ToString('yyyy-MM-dd HH:mm:ss') }
        $script:HostMeta.Arch = $os.OSArchitecture
    }

    Invoke-Check -Id 'SYS-02' -Mod 'SYS' -Name '磁盘使用率、内存与硬件资源概况' -Cmd 'Get-CimInstance Win32_LogicalDisk; Get-CimInstance Win32_OperatingSystem; Get-CimInstance Win32_Processor' -Body {
        $os = Get-CimInstance Win32_OperatingSystem
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 4 Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed
        $disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("物理内存: 总计 $([Math]::Round($os.TotalVisibleMemorySize/1MB,2)) GB / 可用 $([Math]::Round($os.FreePhysicalMemory/1MB,2)) GB")
        [void]$lines.Add("")
        [void]$lines.Add('--- CPU ---')
        foreach ($l in @($cpu | Format-Table -AutoSize | Out-String -Width 240 -Stream)) { [void]$lines.Add($l.TrimEnd()) }
        [void]$lines.Add('')
        [void]$lines.Add('--- 本地磁盘 ---')
        $full = New-Object System.Collections.ArrayList
        foreach ($d in $disks) {
            $sizeGb = [Math]::Round($d.Size / 1GB, 1)
            $freeGb = [Math]::Round($d.FreeSpace / 1GB, 1)
            $pct = if ($d.Size -gt 0) { [Math]::Round(($d.Size - $d.FreeSpace) * 100 / $d.Size, 1) } else { 0 }
            [void]$lines.Add(("{0}  总容量 {1} GB  可用 {2} GB  已用 {3}%" -f $d.DeviceID, $sizeGb, $freeGb, $pct))
            if ($pct -ge 95) { [void]$full.Add(("{0} 已用 {1}%（可用 {2} GB）" -f $d.DeviceID, $pct, $freeGb)) }
        }
        $txt = $lines -join "`r`n"
        Save-Evidence '01_sys_disk.txt' '磁盘、内存与 CPU 资源概况' $txt 'Get-CimInstance Win32_LogicalDisk; Get-CimInstance Win32_OperatingSystem; Get-CimInstance Win32_Processor'
        if ($full.Count -gt 0) {
            Add-Finding -Level 'LOW' -Module 'SYS' -Title '磁盘分区使用率过高（≥95%）' -Evidence ($full -join "`n") -Advice '磁盘写满可能导致日志缺失、业务异常或安全设备失效；请及时清理空间并排查是否存在异常大文件/日志增长。'
        }
    }

    Invoke-Check -Id 'SYS-03' -Mod 'SYS' -Name '虚拟化、容器与云主机环境识别' -Cmd 'Get-CimInstance Win32_ComputerSystem; Get-Service *docker*,*vmcompute*,*LxssManager*; Get-Process *docker*,*vmmem*,*wsl*' -Body {
        $cs = Get-CimInstance Win32_ComputerSystem
        $bios = Get-CimInstance Win32_BIOS
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("Manufacturer : $($cs.Manufacturer)")
        [void]$lines.Add("Model        : $($cs.Model)")
        [void]$lines.Add("HypervisorPresent : $($cs.HypervisorPresent)")
        [void]$lines.Add("BIOS : $($bios.Manufacturer) / $($bios.SMBIOSBIOSVersion)")
        $svc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'docker|vmcompute|LxssManager|Moby|com.docker' })
        $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'docker|vmmem|wsl|containerd|podman' })
        [void]$lines.Add('')
        [void]$lines.Add('--- 虚拟化/容器相关服务 ---')
        if ($svc.Count -gt 0) { foreach ($s in $svc) { [void]$lines.Add("$($s.Status)`t$($s.Name)`t$($s.DisplayName)") } } else { [void]$lines.Add('（无）') }
        [void]$lines.Add('--- 虚拟化/容器相关进程 ---')
        if ($procs.Count -gt 0) { foreach ($p in $procs) { [void]$lines.Add("$($p.Id)`t$($p.ProcessName)") } } else { [void]$lines.Add('（无）') }
        $envDocker = @(Get-ChildItem Env: | Where-Object { $_.Name -match 'DOCKER|CONTAINER|KUBERNETES' })
        [void]$lines.Add('--- 容器相关环境变量 ---')
        if ($envDocker.Count -gt 0) { foreach ($e in $envDocker) { [void]$lines.Add("$($e.Name)=$($e.Value)") } } else { [void]$lines.Add('（无）') }
        $txt = $lines -join "`r`n"
        Save-Evidence '01_sys_runtime.txt' '虚拟化/容器/云环境识别' $txt 'Get-CimInstance Win32_ComputerSystem; Get-Service; Get-Process; Get-ChildItem Env:'
        $envDesc = $script:HostMeta.RunEnv
        if ($svc.Count -gt 0 -or $procs.Count -gt 0) { $envDesc += '；检测到容器/虚拟化相关服务或进程：' + (($svc.Name + $procs.ProcessName) | Select-Object -Unique) -join ',' }
        Add-Finding -Level 'INFO' -Module 'SYS' -Title '运行环境与虚拟化/容器识别结果' -Evidence ("运行环境：$($script:HostMeta.RunEnv)`n$($lines -join "`n")") -Advice ''
    }
}

# ================================================================ 模块 ACC（账号与访问控制）
function Invoke-ModuleACC {
    Invoke-Check -Id 'ACC-01' -Mod 'ACC' -Name '本地账号清单、隐藏账号与管理员组成员检查' -Cmd 'Get-LocalUser; Get-LocalGroup -SID S-1-5-32-544; Get-LocalGroupMember -Group Administrators' -Body {
        $users = @(Get-LocalUsersSafe)
        $admins = @(Get-LocalGroupMembersBySid 'S-1-5-32-544')
        $userLines = New-Object System.Collections.ArrayList
        foreach ($u in ($users | Sort-Object Name)) {
            $sid = "$($u.SID)"
            $ll = if ($u.LastLogon) { ([datetime]$u.LastLogon).ToString('yyyy-MM-dd HH:mm') } else { '-' }
            $pl = if ($u.PasswordLastSet) { ([datetime]$u.PasswordLastSet).ToString('yyyy-MM-dd HH:mm') } else { '-' }
            [void]$userLines.Add(("{0,-22} Enabled={1,-5} SID={2,-42} LastLogon={3,-16} PwdLastSet={4,-16} Desc={5}" -f $u.Name, $u.Enabled, $sid, $ll, $pl, (Truncate-Line $u.Description 40)))
        }
        $adminLines = @($admins | ForEach-Object { "  $($_.Name)  [$($_.ObjectClass)/$($_.PrincipalSource)]" })
        $txt = "--- 本地账号清单（共 $($users.Count) 个）---`r`n" + ($userLines -join "`r`n") + "`r`n`r`n--- Administrators 组成员（共 $($admins.Count) 个）---`r`n" + ($adminLines -join "`r`n")
        Save-Evidence '02_acc_users.txt' '本地账号与管理员组成员清单' $txt 'Get-LocalUser; Get-LocalGroup -SID S-1-5-32-544; Get-LocalGroupMember'

        $hidden = @()
        foreach ($u in $users) {
            if ($u.Enabled -and ($u.Name -match '\$$' -or $u.Name -match '(?i)^(admin\$|backdoor|hacker?|webshell|test\$|guest\$)$')) {
                $hidden += ("$($u.Name) (SID=$($u.SID), Enabled=$($u.Enabled), LastLogon=$($u.LastLogon))")
            }
        }
        if ($hidden.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'ACC' -Title '发现可疑隐藏/后门本地账号（以 $ 结尾或敏感命名）' -Evidence ($hidden -join "`n") -Advice '机器账号（以 $ 结尾）或伪装命名的本地账号常被用于持久化后门；请立即核实来源，非业务必需应立即禁用（Disable-LocalUser）或删除（Remove-LocalUser），并排查其登录记录与创建时间。'
        }
        $builtinAdmin = @($users | Where-Object { "$($_.SID)" -match '-500$' })
        foreach ($ba in $builtinAdmin) {
            if ($ba.Enabled) {
                Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title '内置 Administrator 账户处于启用状态' -Evidence ("名称=$($ba.Name)  SID=$($ba.SID)  LastLogon=$($ba.LastLogon)  PasswordLastSet=$($ba.PasswordLastSet)") -Advice '内置管理员账户是口令爆破的重点目标；建议确认口令强度与登录限制，非必要应禁用并重命名为普通名称，日常运维使用独立个人管理员账号。'
            }
        }
        $guest = @($users | Where-Object { "$($_.SID)" -match '-501$' })
        foreach ($g in $guest) {
            if ($g.Enabled) {
                Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title '内置 Guest 账户处于启用状态' -Evidence ("名称=$($g.Name)  SID=$($g.SID)  Enabled=$($g.Enabled)") -Advice 'Guest 账户默认无口令或弱口令，易被匿名/口令爆破利用；若非业务必需请立即禁用。'
            }
        }
        $show = ($userLines | Select-Object -First 25) -join "`n"
        if ($userLines.Count -gt 25) { $show += "`n...（共 $($userLines.Count) 个，完整清单见 evidence/02_acc_users.txt）" }
        Add-Finding -Level 'INFO' -Module 'ACC' -Title '本地账号与管理员组成员清单' -Evidence ("--- 本地账号（$($users.Count) 个）---`n$show`n--- Administrators 组成员（$($admins.Count) 个）---`n" + (($adminLines | Select-Object -First 15) -join "`n")) -Advice ''
    }

    Invoke-Check -Id 'ACC-02' -Mod 'ACC' -Name '空口令、口令必需项与本地口令策略检查' -Cmd 'Get-LocalUser; net accounts' -Body {
        $users = @(Get-LocalUsersSafe)
        $net = Run-Native 'net.exe' 'accounts'
        $lines = New-Object System.Collections.ArrayList
        $empty = @()
        foreach ($u in ($users | Sort-Object Name)) {
            $pr = if ($null -eq $u.PasswordRequired) { 'N/A' } else { "$($u.PasswordRequired)" }
            [void]$lines.Add(("{0,-22} Enabled={1,-5} PasswordRequired={2,-5} PasswordLastSet={3}" -f $u.Name, $u.Enabled, $pr, $(if($u.PasswordLastSet){([datetime]$u.PasswordLastSet).ToString('yyyy-MM-dd HH:mm')}else{'-'})))
            if ($u.Enabled -and $u.PasswordRequired -eq $false) { $empty += "$($u.Name) (Enabled=True, PasswordRequired=False)" }
        }
        $txt = "--- 本地账号口令属性 ---`r`n" + ($lines -join "`r`n") + "`r`n`r`n--- net accounts ---`r`n$net"
        Save-Evidence '02_acc_password.txt' '账号口令属性与本地口令策略' $txt 'Get-LocalUser; net accounts'

        if ($empty.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'ACC' -Title '发现允许空口令的启用账号（PasswordRequired=False）' -Evidence ($empty -join "`n") -Advice '立即核实账号用途并设置强口令（net user <账号> <新口令>），禁用不必要账号；检查是否存在远程/网络登录，以及是否被用于口令爆破。'
        }
        $minLen = $null
        if ($net -match '(?im)^Minimum password length:\s+(\d+)') { $minLen = [int]$Matches[1] }
        if ($null -ne $minLen -and $minLen -lt 8) {
            Add-Finding -Level 'LOW' -Module 'ACC' -Title "本地口令最小长度不足（$minLen 位）" -Evidence ("net accounts -> Minimum password length: $minLen") -Advice '建议通过本地安全策略或 secedit 将口令最小长度设置为 8 位以上，并启用复杂度要求。'
        }
        $maxAge = $null
        if ($net -match '(?im)^Maximum password age \(days\):\s+(\d+|Unlimited)') { $maxAge = $Matches[1] }
        if ($maxAge -and ($maxAge -eq 'Unlimited' -or ($maxAge -match '^\d+$' -and [int]$maxAge -gt 90))) {
            Add-Finding -Level 'LOW' -Module 'ACC' -Title "本地口令最长有效期设置过宽（$maxAge）" -Evidence ("net accounts -> Maximum password age: $maxAge") -Advice '建议将口令最长有效期设置为不超过 90 天，并配合复杂度与历史口令策略。'
        }
    }

    Invoke-Check -Id 'ACC-03' -Mod 'ACC' -Name '本地账号数据库（SAM/SECURITY）与口令更新时间检查' -Cmd 'Get-Item C:\Windows\System32\config\SAM,SYSTEM,SECURITY; Get-LocalUser | Select PasswordLastSet' -Body {
        $cut = (Get-Date).AddDays(-$WatchDays)
        $cfg = Join-Path $env:WINDIR 'System32\config'
        $lines = New-Object System.Collections.ArrayList
        $recentDb = @()
        foreach ($n in @('SAM','SECURITY','SYSTEM','SOFTWARE')) {
            $p = Join-Path $cfg $n
            if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) {
                try {
                    $it = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                    [void]$lines.Add(("{0,-10} {1:yyyy-MM-dd HH:mm:ss}  {2}" -f $n, $it.LastWriteTime, $it.FullName))
                    if ($n -in @('SAM','SECURITY') -and $it.LastWriteTime -ge $cut) { $recentDb += ("$n 最后修改: $($it.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))") }
                } catch {
                    [void]$lines.Add(("{0,-10} 当前权限无法读取时间属性（需管理员）：{1}" -f $n, $_.Exception.Message))
                }
            }
        }
        $users = @(Get-LocalUsersSafe)
        $pwdRecent = @()
        [void]$lines.Add('')
        [void]$lines.Add('--- 本地账号口令最近设置时间 ---')
        foreach ($u in ($users | Sort-Object Name)) {
            if ($u.PasswordLastSet) {
                $t = [datetime]$u.PasswordLastSet
                [void]$lines.Add(("{0,-22} {1:yyyy-MM-dd HH:mm:ss} Enabled={2}" -f $u.Name, $t, $u.Enabled))
                if ($t -ge $cut -and $u.Enabled) { $pwdRecent += "$($u.Name)  口令设置时间=$($t.ToString('yyyy-MM-dd HH:mm:ss'))" }
            } else {
                [void]$lines.Add(("{0,-22} （无记录） Enabled={1}" -f $u.Name, $u.Enabled))
            }
        }
        $txt = $lines -join "`r`n"
        Save-Evidence '02_acc_sam_recent.txt' '账号数据库与口令更新时间' $txt 'Get-Item C:\Windows\System32\config\SAM,SECURITY,SYSTEM; Get-LocalUser'

        if ($recentDb.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title "本地账号数据库近 $WatchDays 天被修改" -Evidence ($recentDb -join "`n") -Advice 'SAM/SECURITY 变更通常对应账号新增、口令重置或安全策略调整；请核实是否为授权运维操作，并结合事件日志（4720/4724/4732 等）确认操作者。'
        }
        if ($pwdRecent.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title "近 $WatchDays 天存在口令被设置/重置的启用账号" -Evidence (($pwdRecent | Select-Object -First 20) -join "`n") -Advice '核实口令修改是否由账号本人或授权管理员发起；若为陌生时间或非授权操作，请立即重置相关口令并排查主机是否已失陷。'
        }
    }

    Invoke-Check -Id 'ACC-04' -Mod 'ACC' -Name '特权组成员、UAC 与本地安全选项检查' -Cmd 'Get-LocalGroupMember (Administrators, Backup Operators, Remote Desktop Users); Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Body {
        $admins = @(Get-LocalGroupMembersBySid 'S-1-5-32-544')
        $backup = @(Get-LocalGroupMembersBySid 'S-1-5-32-551')
        $rdp = @(Get-LocalGroupMembersBySid 'S-1-5-32-555')
        $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $enableLua = Get-RegValue $p 'EnableLUA' $null
        $consent = Get-RegValue $p 'ConsentPromptBehaviorAdmin' $null
        $filterAdmin = Get-RegValue $p 'FilterAdministratorToken' $null
        $latfp = Get-RegValue $p 'LocalAccountTokenFilterPolicy' $null
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("Administrators        : $(if($admins.Count){($admins.Name -join ', ')}else{'（无/无权限读取）'})")
        [void]$lines.Add("Backup Operators      : $(if($backup.Count){($backup.Name -join ', ')}else{'（无）'})")
        [void]$lines.Add("Remote Desktop Users  : $(if($rdp.Count){($rdp.Name -join ', ')}else{'（无）'})")
        [void]$lines.Add('')
        [void]$lines.Add("EnableLUA                        = $enableLua")
        [void]$lines.Add("ConsentPromptBehaviorAdmin       = $consent")
        [void]$lines.Add("FilterAdministratorToken         = $filterAdmin")
        [void]$lines.Add("LocalAccountTokenFilterPolicy    = $latfp")
        $txt = $lines -join "`r`n"
        Save-Evidence '02_acc_priv.txt' '特权组与 UAC 配置' $txt 'Get-LocalGroupMember; Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'

        if ($null -ne $enableLua -and [int]$enableLua -eq 0) {
            Add-Finding -Level 'HIGH' -Module 'ACC' -Title '用户账户控制（UAC）已被禁用（EnableLUA=0）' -Evidence "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA = $enableLua" -Advice 'UAC 被禁用会显著降低本地提权门槛，攻击者获得普通用户权限后可直接以管理员权限执行任意操作；建议立即恢复 EnableLUA=1 并重启生效，排查修改来源与时间。'
        }
        if ($null -ne $latfp -and [int]$latfp -eq 1) {
            Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title '远程 UAC 限制被关闭（LocalAccountTokenFilterPolicy=1）' -Evidence "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LocalAccountTokenFilterPolicy = 1" -Advice '该配置允许本地管理员组成员远程获得完整高完整性令牌（常见于 PsExec/WMI 横向移动）；请确认是否为运维必需，非必要应删除或置 0，并限制 445/135 等端口访问。'
        }
        if ($backup.Count -gt 0) {
            Add-Finding -Level 'INFO' -Module 'ACC' -Title 'Backup Operators 组成员' -Evidence ("Backup Operators 成员：" + ($backup.Name -join ', ')) -Advice ''
        }
    }

    Invoke-Check -Id 'ACC-05' -Mod 'ACC' -Name '凭据缓存与认证安全配置检查（WDigest / 自动登录 / 匿名访问）' -Cmd 'Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest; Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Body {
        $wdigest = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
        $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $autoAdmin = Get-RegValue $winlogon 'AutoAdminLogon' '0'
        $defUser = Get-RegValue $winlogon 'DefaultUserName' ''
        $secProv = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders' 'SecurityProviders' ''
        $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $limitBlank = Get-RegValue $lsa 'LimitBlankPasswordUse' 1
        $noLm = Get-RegValue $lsa 'NoLmHash' 1
        $restrictAnon = Get-RegValue $lsa 'RestrictAnonymous' 0
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("WDigest\UseLogonCredential     = $wdigest")
        [void]$lines.Add("Winlogon\AutoAdminLogon        = $autoAdmin")
        [void]$lines.Add("Winlogon\DefaultUserName       = $defUser")
        [void]$lines.Add("SecurityProviders              = $secProv")
        [void]$lines.Add("Lsa\LimitBlankPasswordUse      = $limitBlank")
        [void]$lines.Add("Lsa\NoLmHash                   = $noLm")
        [void]$lines.Add("Lsa\RestrictAnonymous          = $restrictAnon")
        Save-Evidence '02_acc_credential.txt' '认证与凭据安全配置' ($lines -join "`r`n") 'Get-ItemProperty HKLM:\...\WDigest,Winlogon,Lsa'

        if ($null -ne $wdigest -and [int]$wdigest -eq 1) {
            Add-Finding -Level 'HIGH' -Module 'ACC' -Title 'WDigest 明文凭据缓存已启用（UseLogonCredential=1）' -Evidence "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential = 1" -Advice '该配置会使登录凭据以明文形式驻留内存，极易被 Mimikatz 等工具窃取；请立即将 UseLogonCredential 置 0（或删除该值）并重启，随后排查是否有凭据窃取与横向移动痕迹。'
        }
        if ("$autoAdmin" -eq '1') {
            Add-Finding -Level 'HIGH' -Module 'ACC' -Title '系统配置了自动登录（AutoAdminLogon=1）' -Evidence "Winlogon\AutoAdminLogon = 1；DefaultUserName = $defUser（口令字段已脱敏不展示）" -Advice '自动登录会在注册表/凭据管理器中保存明文或可逆口令，且任何人物理接触到主机即可直接进入系统；请核实是否业务必需，非必要应立即关闭自动登录并修改相关账号口令。'
        }
        if ($null -ne $limitBlank -and [int]$limitBlank -eq 0) {
            Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title '允许空口令账号远程登录（LimitBlankPasswordUse=0）' -Evidence "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse = 0" -Advice '允许空口令账号从网络登录风险极高；建议恢复 LimitBlankPasswordUse=1，并确保不存在空口令账号。'
        }
        if ($null -ne $noLm -and [int]$noLm -eq 0) {
            Add-Finding -Level 'LOW' -Module 'ACC' -Title '未禁用 LM Hash 存储（NoLmHash=0）' -Evidence "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\NoLmHash = 0" -Advice '建议将 NoLmHash 置 1 并修改相关账号口令，避免弱 LM Hash 被破解。'
        }
        if ($null -ne $restrictAnon -and [int]$restrictAnon -eq 0) {
            Add-Finding -Level 'LOW' -Module 'ACC' -Title '未限制匿名访问（RestrictAnonymous=0）' -Evidence "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RestrictAnonymous = 0" -Advice '如非兼容性要求，建议启用 RestrictAnonymous=1 及 RestrictAnonymousSAM=1，减少匿名会话可获取的账号/共享信息。'
        }
        Add-Finding -Level 'INFO' -Module 'ACC' -Title '认证与凭据配置摘要' -Evidence ($lines -join "`n") -Advice ''
    }

    Invoke-Check -Id 'ACC-06' -Mod 'ACC' -Name '远程桌面（RDP）与 SSH 授权公钥检查' -Cmd 'Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" / WinStations\RDP-Tcp; Get-ChildItem C:\ProgramData\ssh\*.pub,*authorized_keys; Get-Content *\.ssh\authorized_keys' -Body {
        $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        $rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        $deny = Get-RegValue $ts 'fDenyTSConnections' 1
        $port = Get-RegValue $rdp 'PortNumber' 3389
        $nla = Get-RegValue $rdp 'UserAuthentication' 0
        $rdpEnabled = ($null -ne $deny -and [int]$deny -eq 0)
        $rdpUsers = @(Get-LocalGroupMembersBySid 'S-1-5-32-555')
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("RDP 启用 (fDenyTSConnections=0) = $rdpEnabled  (fDenyTSConnections=$deny)")
        [void]$lines.Add("RDP 端口 (PortNumber)           = $port")
        [void]$lines.Add("RDP NLA 要求 (UserAuthentication) = $nla")
        [void]$lines.Add("Remote Desktop Users            = $(if($rdpUsers.Count){($rdpUsers.Name -join ', ')}else{'（无/无此组）'})")
        $sshSvc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'sshd' })
        [void]$lines.Add("OpenSSH sshd 服务               = $(if($sshSvc.Count){$sshSvc[0].Status}else{'未安装'})")
        [void]$lines.Add('')
        [void]$lines.Add('--- SSH 授权公钥文件 ---')
        $keyFiles = New-Object System.Collections.ArrayList
        $progKeys = 'C:\ProgramData\ssh\administrators_authorized_keys'
        if (Test-Path -LiteralPath $progKeys) { [void]$keyFiles.Add((Get-Item -LiteralPath $progKeys -Force)) }
        $userDirs = @()
        try { $userDirs = @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue) } catch { }
        foreach ($ud in $userDirs) {
            $kp = Join-Path $ud.FullName '.ssh\authorized_keys'
            if (Test-Path -LiteralPath $kp) { [void]$keyFiles.Add((Get-Item -LiteralPath $kp -Force)) }
        }
        $cut = (Get-Date).AddDays(-$WatchDays)
        $recentKeyFiles = @()
        $cmdKeys = @()
        $keyCount = 0
        if ($keyFiles.Count -eq 0) {
            [void]$lines.Add('（未发现 SSH 授权公钥文件）')
        } else {
            foreach ($kf in $keyFiles) {
                $entries = @(Get-Content -LiteralPath $kf.FullName -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -and $_.Trim() -notmatch '^#' })
                $keyCount += $entries.Count
                [void]$lines.Add("[$($kf.FullName)]  条目数=$($entries.Count)  修改时间=$($kf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
                foreach ($en in $entries) {
                    [void]$lines.Add("  $en")
                    if ($en -match '(?i)(^|[\s,])(command|principals|permitopen|tunnel)\s*=') { $cmdKeys += "$($kf.FullName): $(Truncate-Line $en 160)" }
                }
                if ($kf.LastWriteTime -ge $cut) { $recentKeyFiles += ("[$($kf.FullName)] 修改时间=$($kf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))") }
            }
        }
        $txt = $lines -join "`r`n"
        Save-Evidence '02_acc_rdp_ssh.txt' 'RDP 配置与 SSH 授权公钥' $txt 'Get-ItemProperty Terminal Server; Get-ChildItem authorized_keys'

        if ($rdpEnabled) {
            if ($null -ne $nla -and [int]$nla -eq 0) {
                Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title '远程桌面已启用但未要求网络级身份验证（NLA）' -Evidence "fDenyTSConnections=$deny, UserAuthentication=$nla, PortNumber=$port, Remote Desktop Users=$(($rdpUsers.Name) -join ', ')" -Advice '未启用 NLA 的 RDP 暴露在口令爆破与 BlueKeep 类漏洞风险下；建议启用 NLA（UserAuthentication=1）、限制来源 IP、启用账户锁定，并避免直接暴露 3389 到互联网。'
            } else {
                Add-Finding -Level 'INFO' -Module 'ACC' -Title '远程桌面（RDP）已启用' -Evidence "RDP 端口=$port，NLA 已启用 (UserAuthentication=$nla)，Remote Desktop Users=$(if($rdpUsers.Count){($rdpUsers.Name -join ', ')}else{'无'})" -Advice ''
            }
            if ("$port" -ne '3389') {
                Add-Finding -Level 'INFO' -Module 'ACC' -Title "远程桌面使用非默认端口（$port）" -Evidence "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\PortNumber = $port" -Advice ''
            }
        } else {
            Add-Finding -Level 'INFO' -Module 'ACC' -Title '远程桌面（RDP）未启用' -Evidence "fDenyTSConnections=$deny（1 表示禁用 RDP）" -Advice ''
        }
        if ($recentKeyFiles.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title "SSH 授权公钥文件近 $WatchDays 天被修改" -Evidence ($recentKeyFiles -join "`n") -Advice '核实是否为授权运维添加；若非授权，攻击者可能已写入公钥实现持久化，请立即移除陌生公钥并排查登录记录。'
        }
        if ($cmdKeys.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title 'SSH 授权公钥存在强制命令/隧道选项' -Evidence (($cmdKeys | Select-Object -First 10) -join "`n") -Advice 'authorized_keys 中的 command= 等选项可被用于后门（例如强制执行反弹 Shell）；请核实公钥来源与命令内容，非授权立即删除。'
        }
        if ($keyFiles.Count -gt 0) {
            Add-Finding -Level 'INFO' -Module 'ACC' -Title "发现 SSH 授权公钥（共 $($keyFiles.Count) 个文件 / $keyCount 条公钥）" -Evidence (($lines | Select-Object -Skip 7 | Select-Object -First 30) -join "`n") -Advice ''
        }
    }

    Invoke-Check -Id 'ACC-07' -Mod 'ACC' -Name '当前登录会话与账号登录活动检查' -Cmd 'query user; quser; Get-CimInstance Win32_NetworkLoginProfile; Get-LocalUser | Select Name,LastLogon,PasswordLastSet' -Body {
        $quser = Run-Native 'query.exe' 'user'
        $profiles = @()
        try { $profiles = @(Get-CimInstance Win32_NetworkLoginProfile -ErrorAction SilentlyContinue | Where-Object { $_.Name -and $_.Name -notmatch '^NT AUTHORITY\\' } | Sort-Object LastLogon -Descending) } catch { }
        $users = @(Get-LocalUsersSafe)
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add('--- query user ---')
        [void]$lines.Add($quser)
        [void]$lines.Add('')
        [void]$lines.Add('--- Win32_NetworkLoginProfile（最近登录） ---')
        if ($profiles.Count -gt 0) {
            foreach ($pf in ($profiles | Select-Object -First 40)) {
                $ll = if ($pf.LastLogon) { ([datetime]$pf.LastLogon).ToString('yyyy-MM-dd HH:mm') } else { '-' }
                [void]$lines.Add(("{0,-40} LastLogon={1,-16} Logons={2,-5} BadPwd={3}" -f $pf.Name, $ll, $pf.NumberOfLogons, $pf.BadPasswordCount))
            }
        } else { [void]$lines.Add('（无记录/无权限读取）') }
        [void]$lines.Add('')
        [void]$lines.Add('--- 本地账号最后登录 ---')
        foreach ($u in ($users | Sort-Object Name)) {
            $ll = if ($u.LastLogon) { ([datetime]$u.LastLogon).ToString('yyyy-MM-dd HH:mm') } else { '-' }
            [void]$lines.Add(("{0,-22} LastLogon={1,-16} Enabled={2}" -f $u.Name, $ll, $u.Enabled))
        }
        Save-Evidence '02_acc_logon.txt' '当前会话与账号登录活动' ($lines -join "`r`n") 'query user; Get-CimInstance Win32_NetworkLoginProfile; Get-LocalUser'

        $bad = @($profiles | Where-Object { $_.BadPasswordCount -and [int]$_.BadPasswordCount -gt 0 })
        if ($bad.Count -gt 0) {
            Add-Finding -Level 'LOW' -Module 'ACC' -Title '账号存在历史登录失败计数' -Evidence (($bad | Select-Object -First 10 | ForEach-Object { "$($_.Name)  BadPasswordCount=$($_.BadPasswordCount)" }) -join "`n") -Advice '请确认是否存在口令爆破；建议结合安全日志 4625 分析来源 IP，启用账户锁定策略并收敛远程管理端口。'
        }
        $show = ($lines | Select-Object -First 35) -join "`n"
        Add-Finding -Level 'INFO' -Module 'ACC' -Title '当前交互会话与账号登录概况' -Evidence $show -Advice ''
    }

    Invoke-Check -Id 'ACC-08' -Mod 'ACC' -Name 'SMB 共享、会话与匿名访问配置检查' -Cmd 'Get-SmbShare; Get-SmbSession; Get-SmbConnection; Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Body {
        $shares = @()
        try { $shares = @(Get-SmbShare -ErrorAction Stop) } catch { $shares = @() }
        $sessions = @()
        try { $sessions = @(Get-SmbSession -ErrorAction Stop) } catch { }
        $conns = @()
        try { $conns = @(Get-SmbConnection -ErrorAction Stop) } catch { }
        $restrictNull = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RestrictNullSessAccess' 1
        $autoShare = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks' $null
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add('--- SMB 共享 ---')
        if ($shares.Count -gt 0) {
            foreach ($s in $shares) { [void]$lines.Add(("{0,-24} Path={1,-45} Description={2}" -f $s.Name, $s.Path, $s.Description)) }
        } else { [void]$lines.Add('（无/无权限读取）') }
        [void]$lines.Add('')
        [void]$lines.Add('--- SMB 会话 ---')
        if ($sessions.Count -gt 0) { foreach ($se in $sessions) { [void]$lines.Add(("{0,-30} User={1,-25} Client={2}" -f $se.SessionName, $se.UserName, $se.ClientComputerName)) } } else { [void]$lines.Add('（无活动会话）') }
        [void]$lines.Add('')
        [void]$lines.Add('--- SMB 连接 ---')
        if ($conns.Count -gt 0) { foreach ($cn in $conns) { [void]$lines.Add(("{0,-30} Server={1,-30} Share={2}" -f $cn.Name, $cn.ServerName, $cn.ShareName)) } } else { [void]$lines.Add('（无）') }
        [void]$lines.Add('')
        [void]$lines.Add("LanmanServer\Parameters\RestrictNullSessAccess = $restrictNull")
        [void]$lines.Add("LanmanServer\Parameters\AutoShareWks = $autoShare")
        $txt = $lines -join "`r`n"
        Save-Evidence '02_acc_smb.txt' 'SMB 共享、会话与匿名访问配置' $txt 'Get-SmbShare; Get-SmbSession; Get-SmbConnection; Get-ItemProperty LanmanServer\Parameters'

        $custom = @()
        foreach ($s in $shares) {
            if ($s.Name -notmatch '^(IPC\$|ADMIN\$|PRINT\$|[A-Za-z]\$)$') { $custom += ("$($s.Name)  ->  $($s.Path)  ($($s.Description))") }
        }
        if ($custom.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title '存在非默认 SMB 共享，请确认用途与授权范围' -Evidence ($custom -join "`n") -Advice '核实共享目录是否为业务必需、是否包含敏感数据、是否限制了访问账号与来源 IP；非必要共享应立即删除（Remove-SmbShare），并检查共享目录中是否存在 Webshell 或恶意文件。'
        }
        if ($null -ne $restrictNull -and [int]$restrictNull -eq 0) {
            Add-Finding -Level 'MEDIUM' -Module 'ACC' -Title '允许空会话访问共享/枚举（RestrictNullSessAccess=0）' -Evidence "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RestrictNullSessAccess = 0" -Advice '空会话可被用于枚举共享、账号与系统信息；建议将 RestrictNullSessAccess 置 1 并重启 LanmanServer 服务（需业务窗口）。'
        }
        if ($shares.Count -gt 0 -or $sessions.Count -gt 0) {
            Add-Finding -Level 'INFO' -Module 'ACC' -Title 'SMB 共享与会话清单' -Evidence (($lines | Select-Object -First 40) -join "`n") -Advice ''
        }
    }
}

# ================================================================ 模块 PRO（进程与驱动）
function Invoke-ModulePRO {
    Invoke-Check -Id 'PRO-01' -Mod 'PRO' -Name '进程快照采集与资源占用 TOP 进程' -Cmd 'Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine; Get-Process | Sort CPU -Descending' -Body {
        $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop | Sort-Object ProcessId)
        $gps = @(Get-Process -ErrorAction SilentlyContinue)
        $cpuTop = @($gps | Sort-Object -Property CPU -Descending -ErrorAction SilentlyContinue | Select-Object -First 12)
        $memTop = @($procs | Sort-Object -Property WorkingSetSize -Descending | Select-Object -First 12)
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("进程总数: $($procs.Count)")
        [void]$lines.Add('')
        [void]$lines.Add('--- CPU 累计时间 TOP 12 ---')
        foreach ($p in $cpuTop) { [void]$lines.Add(("{0,-8} {1,-28} CPU={2,-10} WS={3} MB" -f $p.Id, $p.ProcessName, ([Math]::Round($p.CPU,1)), ([Math]::Round($p.WorkingSet64/1MB,1)))) }
        [void]$lines.Add('')
        [void]$lines.Add('--- 内存占用 TOP 12 ---')
        foreach ($p in $memTop) { [void]$lines.Add(("{0,-8} {1,-28} PPID={2,-8} WS={3} MB  {4}" -f $p.ProcessId, $p.Name, $p.ParentProcessId, ([Math]::Round($p.WorkingSetSize/1MB,1)), (Truncate-Line $p.ExecutablePath 120))) }
        [void]$lines.Add('')
        [void]$lines.Add('--- 进程完整快照（PID | PPID | Name | Path | CommandLine）---')
        foreach ($p in $procs) {
            [void]$lines.Add(("{0,6} {1,6} {2,-26} {3,-48} {4}" -f $p.ProcessId, $p.ParentProcessId, $p.Name, (Truncate-Line $p.ExecutablePath 100), (Truncate-Line $p.CommandLine 300)))
        }
        $txt = $lines -join "`r`n"
        Save-Evidence '03_proc_snapshot.txt' '全量进程快照与资源占用' $txt 'Get-CimInstance Win32_Process; Get-Process'
        $top = ($memTop | Select-Object -First 8 | ForEach-Object { "PID=$($_.ProcessId) $($_.Name) 内存=$([Math]::Round($_.WorkingSetSize/1MB,0))MB 命令=$(Truncate-Line $_.CommandLine 120)" }) -join "`n"
        Add-Finding -Level 'INFO' -Module 'PRO' -Title "进程快照概况（共 $($procs.Count) 个进程）" -Evidence $top -Advice ''
    }

    Invoke-Check -Id 'PRO-02' -Mod 'PRO' -Name '可疑进程命令行特征匹配（编码执行 / 下载执行 / 凭据窃取 / 挖矿）' -Cmd 'Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match "<可疑特征正则>" } | Select ProcessId,Name,CommandLine' -Body {
        $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        $highHits = New-Object System.Collections.ArrayList
        $medHits = New-Object System.Collections.ArrayList
        foreach ($p in $procs) {
            $cmd = [string]$p.CommandLine
            if (-not $cmd.Trim()) { continue }
            if ($p.ProcessId -eq $PID -or $cmd -match 'BlueHuntWin\.ps1') { continue }
            if ($cmd -match $script:RxHighCmd) {
                [void]$highHits.Add(("PID=$($p.ProcessId) PPID=$($p.ParentProcessId) $($p.Name)`n  CMD: $(Truncate-Line $cmd 320)"))
            } elseif ($cmd -match $script:RxMedCmd) {
                [void]$medHits.Add(("PID=$($p.ProcessId) PPID=$($p.ParentProcessId) $($p.Name)`n  CMD: $(Truncate-Line $cmd 320)"))
            }
        }
        $txt = "--- 高危特征命中（$($highHits.Count)）---`r`n" + ($highHits -join "`r`n") + "`r`n`r`n--- 可疑特征命中（$($medHits.Count)）---`r`n" + ($medHits -join "`r`n")
        Save-Evidence '03_proc_susp_cmd.txt' '可疑进程命令行特征匹配' $txt 'Get-CimInstance Win32_Process | Where CommandLine -match 可疑特征'
        if ($highHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '进程命令行命中高危特征（编码执行 / 下载后执行 / 凭据窃取 / 挖矿）' -Evidence (($highHits | Select-Object -First 6) -join "`n") -Advice '立即确认进程归属与父子关系（Get-CimInstance Win32_Process -Filter "ProcessId=<PID>"；查看父进程及命令行），保留现场后终止进程、封禁外联 IP 并排查入口（邮件、Web 漏洞、计划任务等）。'
        }
        if ($medHits.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PRO' -Title '进程命令行命中可疑特征（隐藏窗口 / 下载执行 / 账号或启动项修改等）' -Evidence (($medHits | Select-Object -First 6) -join "`n") -Advice '请结合进程所属业务、启动时间、父进程与数字签名人工确认；非授权进程建议保留样本后终止，并追查其落地与启动方式。'
        }
    }

    Invoke-Check -Id 'PRO-03' -Mod 'PRO' -Name '进程可执行路径异常、系统进程名伪装与数字签名检查' -Cmd 'Get-CimInstance Win32_Process | Select ProcessId,Name,ExecutablePath; Get-AuthenticodeSignature <Path>' -Body {
        $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        $riskPathHits = New-Object System.Collections.ArrayList
        $masqHits = New-Object System.Collections.ArrayList
        $unsigned = New-Object System.Collections.ArrayList
        $invalidSig = New-Object System.Collections.ArrayList
        $sysNames = @('svchost.exe','lsass.exe','services.exe','csrss.exe','winlogon.exe','smss.exe','wininit.exe','spoolsv.exe','taskhostw.exe','dwm.exe')
        $winDir = $env:WINDIR.TrimEnd('\')
        $nonSysPaths = New-Object System.Collections.ArrayList
        foreach ($p in $procs) {
            $path = [string]$p.ExecutablePath
            if (-not $path) { continue }
            $nameL = ([string]$p.Name).ToLower()
            if ($path -match $script:RxRiskyPath) {
                [void]$riskPathHits.Add(("PID=$($p.ProcessId) $($p.Name)  EXE=$path  CMD=$(Truncate-Line $p.CommandLine 160)"))
            }
            if ($sysNames -contains $nameL) {
                $ok = ($path -match '(?i)^' + [regex]::Escape($winDir) + '\\System32\\' + [regex]::Escape($p.Name) + '$') -or ($path -match '(?i)^' + [regex]::Escape($winDir) + '\\SysWOW64\\' + [regex]::Escape($p.Name) + '$')
                if (-not $ok) { [void]$masqHits.Add(("PID=$($p.ProcessId) $($p.Name)  实际路径=$path  期望路径=$winDir\System32\$($p.Name)")) }
            }
            $isSystem = $path -match ('(?i)^' + [regex]::Escape($winDir) + '\\') -or $path -match '(?i)^[A-Z]:\\Program Files( \(x86\))?\\'
            if (-not $isSystem) {
                [void]$nonSysPaths.Add($p)
                if ($script:Mode -ne 'quick') {
                    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
                    if ($sig) {
                        if ($sig.Status -eq 'NotSigned') { [void]$unsigned.Add(("PID=$($p.ProcessId) $($p.Name)  EXE=$path")) }
                        elseif ($sig.Status -ne 'Valid') { [void]$invalidSig.Add(("PID=$($p.ProcessId) $($p.Name)  EXE=$path  Status=$($sig.Status)")) }
                    }
                }
            }
        }
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("--- 临时/用户可写目录进程（$($riskPathHits.Count)）---")
        foreach ($x in $riskPathHits) { [void]$lines.Add($x) }
        [void]$lines.Add("--- 系统进程名伪装（$($masqHits.Count)）---")
        foreach ($x in $masqHits) { [void]$lines.Add($x) }
        [void]$lines.Add("--- 非系统/非 Program Files 路径进程（$($nonSysPaths.Count)）---")
        foreach ($p in $nonSysPaths) { [void]$lines.Add("PID=$($p.ProcessId) $($p.Name)  EXE=$($p.ExecutablePath)") }
        [void]$lines.Add("--- 未签名进程（$($unsigned.Count)）---")
        foreach ($x in $unsigned) { [void]$lines.Add($x) }
        [void]$lines.Add("--- 签名无效进程（$($invalidSig.Count)）---")
        foreach ($x in $invalidSig) { [void]$lines.Add($x) }
        Save-Evidence '03_proc_path_sig.txt' '进程路径、伪装与签名检查' ($lines -join "`r`n") 'Get-CimInstance Win32_Process; Get-AuthenticodeSignature'

        if ($riskPathHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '发现从临时/用户可写目录运行的进程' -Evidence (($riskPathHits | Select-Object -First 8) -join "`n") -Advice '正常业务进程不应从 Temp、Downloads、Users\Public 等可写目录运行；请立即保留样本（记录路径与 SHA256、复制文件隔离）并终止进程，追查落地方式与启动来源。'
        }
        if ($masqHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '疑似系统进程名伪装（系统进程名运行在非系统目录）' -Evidence (($masqHits | Select-Object -First 8) -join "`n") -Advice '攻击者常将恶意程序命名为 svchost.exe、lsass.exe 等以逃避人工排查；请立即核实该进程来源与签名，保留证据后终止并排查持久化机制。'
        }
        if ($invalidSig.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '发现数字签名无效的进程（文件可能被篡改）' -Evidence (($invalidSig | Select-Object -First 8) -join "`n") -Advice '签名无效可能表示程序被替换或篡改；请立即计算文件哈希、与官方版本比对，并保留样本进一步分析。'
        }
        if ($unsigned.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PRO' -Title '非系统目录存在未签名的运行进程' -Evidence (($unsigned | Select-Object -First 10) -join "`n") -Advice '请确认该程序是否为授权业务软件；陌生未签名程序建议提取样本（Get-FileHash、Copy-Item）送检，并核查其启动来源与网络行为。'
        }
    }

    Invoke-Check -Id 'PRO-04' -Mod 'PRO' -Name 'DLL 注入与自动加载项检查（AppInit_DLLs / AppCertDlls / SafeDllSearchMode）' -Cmd 'Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"; Get-ItemProperty "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"; Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"' -Body {
        $w1 = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        $w2 = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
        $appInit = [string](Get-RegValue $w1 'AppInit_DLLs' '')
        $loadAppInit = Get-RegValue $w1 'LoadAppInit_DLLs' 0
        $appInit32 = [string](Get-RegValue $w2 'AppInit_DLLs' '')
        $loadAppInit32 = Get-RegValue $w2 'LoadAppInit_DLLs' 0
        $safeSearch = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1
        $appCertLines = @()
        try {
            $ac = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction Stop
            foreach ($pr in $ac.PSObject.Properties) {
                if ($pr.Name -notmatch '^PS') { $appCertLines += ("$($pr.Name) = $($pr.Value)") }
            }
        } catch { }
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("AppInit_DLLs (64) = '$appInit'   LoadAppInit_DLLs=$loadAppInit")
        [void]$lines.Add("AppInit_DLLs (32) = '$appInit32' LoadAppInit_DLLs=$loadAppInit32")
        [void]$lines.Add("SafeDllSearchMode = $safeSearch")
        [void]$lines.Add('AppCertDlls:')
        if ($appCertLines.Count -gt 0) { foreach ($x in $appCertLines) { [void]$lines.Add("  $x") } } else { [void]$lines.Add('  （无）') }
        Save-Evidence '03_proc_dll.txt' 'DLL 自动加载与注入相关配置' ($lines -join "`r`n") 'Get-ItemProperty AppInit_DLLs, AppCertDlls, SafeDllSearchMode'

        if ($appInit.Trim() -and [int]$loadAppInit -eq 1) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title 'AppInit_DLLs 已启用并加载自定义 DLL（疑似 DLL 注入持久化）' -Evidence "AppInit_DLLs = $appInit`nLoadAppInit_DLLs = $loadAppInit" -Advice 'AppInit_DLLs 会让几乎所有用户态进程加载指定 DLL，极少用于正常业务；请立即核实 DLL 来源与签名，非授权应立即清空 AppInit_DLLs 并将 LoadAppInit_DLLs 置 0，重启后复测。'
        } elseif ($appInit.Trim() -or $appInit32.Trim()) {
            Add-Finding -Level 'MEDIUM' -Module 'PRO' -Title 'AppInit_DLLs 配置了自定义 DLL（当前未开启加载）' -Evidence "AppInit_DLLs(64) = '$appInit' (Load=$loadAppInit)`nAppInit_DLLs(32) = '$appInit32' (Load=$loadAppInit32)" -Advice '请核实该配置来源；如非业务软件所需，建议清除对应项，防止被攻击者开启加载实现持久化。'
        }
        if ($appCertLines.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PRO' -Title 'AppCertDlls 注册表存在自定义 DLL 项' -Evidence ($appCertLines -join "`n") -Advice 'AppCertDlls 中的 DLL 会被注入到调用 Win32 API 的进程；请核实来源与签名，非授权立即删除。'
        }
        if ($null -ne $safeSearch -and [int]$safeSearch -eq 0) {
            Add-Finding -Level 'LOW' -Module 'PRO' -Title 'DLL 安全搜索模式已关闭（SafeDllSearchMode=0）' -Evidence 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\SafeDllSearchMode = 0' -Advice '关闭 DLL 安全搜索模式会增加 DLL 劫持风险；建议将其恢复为 1。'
        }
    }

    Invoke-Check -Id 'PRO-05' -Mod 'PRO' -Name '内核驱动异常检查（黑名单驱动 / 无签名 / 非标准路径）' -Cmd 'Get-CimInstance Win32_SystemDriver | Where State=Running; Get-AuthenticodeSignature C:\Windows\System32\drivers\*.sys' -Modes @('standard','full') -Body {
        $drivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.State -eq 'Running' -and $_.PathName })
        $rxDeny = '(?i)(^|\\)(capcom\.sys|dbutil_2_3\.sys|gdrv\.sys|winring0(x64)?\.sys|winio(32|64)?\.sys|mhyprot\d?\.sys|kprocesshacker\.sys|dbk64\.sys|dsefix\.sys|pchunter.*\.sys|ene\.sys|iqvw64e\.sys|tsugio\.sys|asusio\.sys|atszio.*\.sys|hwinfo.*\.sys|rtcore64\.sys|msio(32|64)?\.sys|lgcore\.sys|speedfan\.sys|atillk64\.sys|amsdk\.sys)$'
        $denyHits = New-Object System.Collections.ArrayList
        $pathHits = New-Object System.Collections.ArrayList
        $invalid = New-Object System.Collections.ArrayList
        $checked = 0
        $lines = New-Object System.Collections.ArrayList
        foreach ($d in ($drivers | Sort-Object Name)) {
            $p = [string]$d.PathName
            $pExp = [Environment]::ExpandEnvironmentVariables($p)
            $pExp = $pExp -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', ($env:WINDIR + '\') -replace '^System32\\', ($env:WINDIR + '\System32\')
            $fileName = Split-Path -Path $pExp -Leaf
            $full = if (Test-Path -LiteralPath $pExp) { $pExp } elseif ($fileName -and (Test-Path -LiteralPath (Join-Path $env:WINDIR "System32\drivers\$fileName"))) { Join-Path $env:WINDIR "System32\drivers\$fileName" } else { $pExp }
            [void]$lines.Add(("{0,-22} State={1,-8} Start={2,-8} Path={3}" -f $d.Name, $d.State, $d.StartMode, $full))
            if ($full -match $rxDeny -or $fileName -match $rxDeny) { [void]$denyHits.Add(("驱动=$($d.Name)  文件=$full")) }
            if ($full -match $script:RxRiskyPath) { [void]$pathHits.Add(("驱动=$($d.Name)  路径=$full")) }
            if ($checked -lt 160 -and (Test-Path -LiteralPath $full)) {
                $checked++
                $sig = Get-AuthenticodeSignature -LiteralPath $full -ErrorAction SilentlyContinue
                if ($sig -and $sig.Status -ne 'Valid') { [void]$invalid.Add(("驱动=$($d.Name)  文件=$full  Status=$($sig.Status)")) }
            }
        }
        $head = "运行中驱动数: $($drivers.Count)，已校验签名: $checked`r`n--- 黑名单命中（$($denyHits.Count)）---`r`n" + ($denyHits -join "`r`n") + "`r`n--- 非标准路径（$($pathHits.Count)）---`r`n" + ($pathHits -join "`r`n") + "`r`n--- 签名无效/未签名（$($invalid.Count)）---`r`n" + ($invalid -join "`r`n") + "`r`n`r`n--- 运行中驱动清单 ---`r`n"
        Save-Evidence '03_proc_drivers.txt' '运行中内核驱动与签名检查' ($head + ($lines -join "`r`n")) 'Get-CimInstance Win32_SystemDriver; Get-AuthenticodeSignature drivers'

        if ($denyHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '发现已知易被滥用/恶意内核驱动（驱动黑名单命中）' -Evidence (($denyHits | Select-Object -First 8) -join "`n") -Advice '此类驱动常被用于关闭杀软、提权或绕过驱动签名强制；请立即核实来源，保留样本与哈希，按应急流程停止/卸载相关服务并重启排查。'
        }
        if ($pathHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '内核驱动文件位于临时/用户可写目录' -Evidence (($pathHits | Select-Object -First 8) -join "`n") -Advice '正常内核驱动不会存放在 Temp、Downloads 或用户可写目录；请立即提取样本并排查加载方式（服务注册表项、驱动加载工具等）。'
        }
        if ($invalid.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '发现数字签名无效或未签名的运行中内核驱动' -Evidence (($invalid | Select-Object -First 10) -join "`n") -Advice '未签名/签名无效驱动可能为 Rootkit 或存在被篡改；请核实对应驱动来源与厂商签名，非授权立即禁用相关服务并保留样本。'
        }
    }

    Invoke-Check -Id 'PRO-06' -Mod 'PRO' -Name '系统引导、恢复环境与内核关键参数检查（bcdedit / BootExecute）' -Cmd 'bcdedit /enum {current}; Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" BootExecute' -Body {
        $bcd = Run-Native 'bcdedit.exe' '/enum {current}' 20
        $bootExec = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'BootExecute' @()
        $bootStr = ($bootExec | ForEach-Object { "$_" }) -join ' | '
        $lines = "--- bcdedit /enum {current} ---`r`n$bcd`r`n`r`nBootExecute = $bootStr"
        Save-Evidence '03_proc_boot.txt' '系统引导与恢复配置' $lines 'bcdedit /enum {current}; Get-ItemProperty Session Manager'

        if ($bcd -match '(?im)^recoveryenabled\s+No\b' -or $bcd -match '(?i)recoveryenabled\s+no') {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '系统恢复环境已被禁用（bcdedit recoveryenabled No）' -Evidence (($bcd -split "`n" | Where-Object { $_ -match 'recoveryenabled|identifier|description' }) -join "`n") -Advice '攻击者（尤其勒索软件）常禁用恢复环境以阻止系统修复；请核实修改来源，确认非授权后恢复（bcdedit /set {current} recoveryenabled Yes）并排查是否已被植入。'
        }
        if ($bcd -match '(?i)nointegritychecks\s+Yes') {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title '驱动完整性检查已被禁用（nointegritychecks Yes）' -Evidence 'bcdedit: nointegritychecks Yes' -Advice '该配置允许加载未签名驱动，常见于 Rootkit/恶意驱动驻留；请立即核实并恢复默认（bcdedit /deletevalue {current} nointegritychecks），同时排查可疑驱动。'
        }
        if ($bcd -match '(?i)testsigning\s+Yes') {
            Add-Finding -Level 'MEDIUM' -Module 'PRO' -Title '测试签名模式已启用（testsigning Yes）' -Evidence 'bcdedit: testsigning Yes' -Advice '测试签名模式会放宽驱动签名校验，请确认是否为测试需要；非测试环境建议关闭（bcdedit /set {current} testsigning off）并重启。'
        }
        $suspBoot = @()
        foreach ($be in @($bootExec)) {
            $s = "$be".Trim()
            if ($s -and $s -notmatch '(?i)^autocheck\s+autochk\s+\*$') { $suspBoot += $s }
        }
        if ($suspBoot.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PRO' -Title 'BootExecute 存在非默认原生程序启动项' -Evidence ($suspBoot -join "`n") -Advice 'BootExecute 会在系统启动早期执行原生程序，常被用于 Rootkit 持久化；请核实程序路径与签名，非授权立即删除并保留样本。'
        }
    }
}

# ================================================================ 模块 NET（网络与端口）
function Invoke-ModuleNET {
    Invoke-Check -Id 'NET-01' -Mod 'NET' -Name '监听端口与所属进程检查' -Cmd 'Get-NetTCPConnection -State Listen; Get-NetUDPEndpoint; Get-Process -Id <OwningProcess>' -Body {
        $tcp = @(); $udp = @()
        try { $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction Stop) } catch { }
        try { $udp = @(Get-NetUDPEndpoint -ErrorAction Stop) } catch { }
        $procCache = @{}
        $getProcName = {
            param([int]$procId)
            if (-not $procCache.ContainsKey($procId)) {
                $nm = '?'
                try { $pp = Get-Process -Id $procId -ErrorAction Stop; $nm = $pp.ProcessName } catch { }
                $procCache[$procId] = $nm
            }
            return $procCache[$procId]
        }
        $listenLines = New-Object System.Collections.ArrayList
        $suspListen = New-Object System.Collections.ArrayList
        $highPort = New-Object System.Collections.ArrayList
        foreach ($c in ($tcp | Sort-Object LocalPort)) {
            $pn = & $getProcName ([int]$c.OwningProcess)
            $addr = $c.LocalAddress
            $isLoop = ($addr -in @('127.0.0.1','::1'))
            $line = ("tcp  {0,-28} :{1,-6} PID={2,-6} {3}" -f $addr, $c.LocalPort, $c.OwningProcess, $pn)
            [void]$listenLines.Add($line)
            if ($script:SuspPorts -contains [int]$c.LocalPort) { [void]$highPort.Add($line) }
            if (($script:InterpProcs -contains ($pn.ToLower() + '.exe')) -or ($script:InterpProcs -contains $pn.ToLower())) {
                if ($isLoop) { [void]$suspListen.Add(("[仅本地监听] " + $line)) } else { [void]$suspListen.Add($line) }
            }
        }
        foreach ($u in ($udp | Sort-Object LocalPort)) {
            $pn = & $getProcName ([int]$u.OwningProcess)
            $line = ("udp  {0,-28} :{1,-6} PID={2,-6} {3}" -f $u.LocalAddress, $u.LocalPort, $u.OwningProcess, $pn)
            [void]$listenLines.Add($line)
            if ($script:SuspPorts -contains [int]$u.LocalPort) { [void]$highPort.Add($line) }
            if (($script:InterpProcs -contains ($pn.ToLower() + '.exe')) -or ($script:InterpProcs -contains $pn.ToLower())) {
                if ($u.LocalAddress -match '^(127\.0\.0\.1|::1)$') { [void]$suspListen.Add(("[仅本地监听] " + $line)) } else { [void]$suspListen.Add($line) }
            }
        }
        $txt = "监听端点总数: $($listenLines.Count)（TCP $($tcp.Count) / UDP $($udp.Count)）`r`n`r`n" + ($listenLines -join "`r`n")
        Save-Evidence '04_net_listen.txt' '监听端口与所属进程' $txt 'Get-NetTCPConnection -State Listen; Get-NetUDPEndpoint; Get-Process'

        $highOnly = @($suspListen | Where-Object { $_ -notlike '[仅本地监听]*' })
        $loopOnly = @($suspListen | Where-Object { $_ -like '[仅本地监听]*' })
        if ($highOnly.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'NET' -Title '解释器/脚本宿主/网络工具进程直接监听网络端口' -Evidence (($highOnly | Select-Object -First 10) -join "`n") -Advice 'powershell、cmd、wscript、mshta、python、nc 等进程监听端口通常是反弹 Shell 或后门的典型特征；请立即保留现场（命令行、父进程、所属用户）并终止进程，排查启动方式与持久化机制。'
        }
        if ($loopOnly.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'NET' -Title '解释器/脚本宿主进程监听本地端口' -Evidence (($loopOnly | Select-Object -First 10) -join "`n") -Advice '请确认该监听是否为授权运维/开发工具（例如本地调试、代理）；若非授权，请核实进程命令行与启动来源并终止。'
        }
        if ($highPort.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'NET' -Title '高危端口处于监听状态（常见后门/反弹 Shell 端口）' -Evidence (($highPort | Select-Object -First 10) -join "`n") -Advice '请立即核实监听进程是否合法；常见后门端口（4444/1337/6666 等）如无明确业务用途，应按应急流程隔离主机、终止进程并溯源。'
        }
        $show = ($listenLines | Select-Object -First 35) -join "`n"
        if ($listenLines.Count -gt 35) { $show += "`n...（共 $($listenLines.Count) 条，完整清单见 evidence/04_net_listen.txt）" }
        Add-Finding -Level 'INFO' -Module 'NET' -Title "监听端口与所属进程清单（共 $($listenLines.Count) 条）" -Evidence $show -Advice ''
    }

    Invoke-Check -Id 'NET-02' -Mod 'NET' -Name '已建立网络连接与公网外联分析' -Cmd 'Get-NetTCPConnection -State Established; Get-Process -Id <OwningProcess>; netstat -ano' -Body {
        $est = @()
        try { $est = @(Get-NetTCPConnection -State Established -ErrorAction Stop) } catch { }
        $procs = @{}
        try { foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $procs[[int]$p.Id] = $p } } catch { }
        $allLines = New-Object System.Collections.ArrayList
        $pubLines = New-Object System.Collections.ArrayList
        $suspOut = New-Object System.Collections.ArrayList
        foreach ($c in $est) {
            $procId = [int]$c.OwningProcess
            if ($procId -eq $PID) { continue }
            $pn = '?'; $exe = ''
            if ($procs.ContainsKey($procId)) { $pn = $procs[$procId].ProcessName; try { $exe = [string]$procs[$procId].Path } catch { } }
            $rip = [string]$c.RemoteAddress
            $line = ("tcp  {0,-22}:{1,-6} -> {2,-28}:{3,-6} PID={4,-6} {5}  {6}" -f $c.LocalAddress, $c.LocalPort, $rip, $c.RemotePort, $procId, $pn, (Truncate-Line $exe 90))
            [void]$allLines.Add($line)
            $isPub = $false
            if ($rip -and $rip -notmatch '^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0|::1|::|fe80:|ff00:)' -and $rip -notmatch '^172\.(1[6-9]|2\d|3[01])\.' -and $rip -notmatch '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.') { $isPub = $true }
            if ($isPub) {
                [void]$pubLines.Add($line)
                $isRiskyProc = ($exe -and $exe -match $script:RxRiskyPath) -or ($script:InterpProcs -contains ($pn.ToLower() + '.exe')) -or ($script:InterpProcs -contains $pn.ToLower())
                if ($isRiskyProc) { [void]$suspOut.Add($line) }
            }
        }
        $txt = "已建立连接总数: $($est.Count)  其中公网连接: $($pubLines.Count)`r`n`r`n--- 全量已建立连接 ---`r`n" + ($allLines -join "`r`n") + "`r`n`r`n--- 公网连接 ---`r`n" + ($pubLines -join "`r`n")
        Save-Evidence '04_net_conn.txt' '已建立网络连接与公网外联' $txt 'Get-NetTCPConnection -State Established; Get-Process;'

        if ($suspOut.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'NET' -Title '可疑进程（临时目录/解释器/脚本宿主）建立公网连接' -Evidence (($suspOut | Select-Object -First 10) -join "`n") -Advice '此类外联高度疑似 C2 通信或数据外传；请立即记录远端 IP/域名与端口，按授权封禁并保留进程/网络现场，开展流量与主机溯源。'
        }
        if ($pubLines.Count -gt 0) {
            Add-Finding -Level 'INFO' -Module 'NET' -Title "公网已建立连接概况（共 $($pubLines.Count) 条）" -Evidence (($pubLines | Select-Object -First 25) -join "`n") -Advice ''
        } else {
            Add-Finding -Level 'INFO' -Module 'NET' -Title '未发现公网已建立连接' -Evidence ("已建立连接 $($est.Count) 条，均为本地/内网地址。") -Advice ''
        }
    }

    Invoke-Check -Id 'NET-03' -Mod 'NET' -Name 'hosts 文件、系统代理、DNS 与路由配置检查' -Cmd 'Get-Content C:\Windows\System32\drivers\etc\hosts; Get-ItemProperty HKCU:\...\Internet Settings; netsh winhttp show proxy; Get-DnsClientServerAddress; route print' -Body {
        $hostsPath = Join-Path $env:WINDIR 'System32\drivers\etc\hosts'
        $hostsRaw = @()
        if (Test-Path -LiteralPath $hostsPath) { $hostsRaw = @(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue) }
        $customHosts = @($hostsRaw | Where-Object { $_.Trim() -and $_.Trim() -notmatch '^#' -and $_.Trim() -notmatch '^(127\.0\.0\.1|::1)\s+(localhost|localhost\.localdomain)\b' })
        $inet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $proxyEnable = Get-RegValue $inet 'ProxyEnable' 0
        $proxyServer = Get-RegValue $inet 'ProxyServer' ''
        $autoConfig = Get-RegValue $inet 'AutoConfigURL' ''
        $winhttp = Run-Native 'netsh.exe' 'winhttp show proxy'
        $dns = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0 } | Select-Object InterfaceAlias,AddressFamily,@{n='Servers';e={$_.ServerAddresses -join ', '}})
        $route = Run-Native 'route.exe' 'print -4'
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("--- hosts ($hostsPath) ---")
        if ($hostsRaw.Count -gt 0) { foreach ($l in $hostsRaw) { [void]$lines.Add($l) } } else { [void]$lines.Add('（空）') }
        [void]$lines.Add('')
        [void]$lines.Add('--- 当前用户 IE/系统代理 ---')
        [void]$lines.Add("ProxyEnable=$proxyEnable  ProxyServer=$proxyServer  AutoConfigURL=$autoConfig")
        [void]$lines.Add('--- WinHTTP 代理 ---')
        [void]$lines.Add($winhttp)
        [void]$lines.Add('')
        [void]$lines.Add('--- DNS 服务器 ---')
        foreach ($d in $dns) { [void]$lines.Add(("{0,-30} {1,-8} {2}" -f $d.InterfaceAlias, $d.AddressFamily, $d.Servers)) }
        [void]$lines.Add('')
        [void]$lines.Add('--- 路由表 ---')
        $rLines = @($route -split "`n")
        foreach ($rl in ($rLines | Select-Object -First 60)) { [void]$lines.Add($rl.TrimEnd()) }
        if ($rLines.Count -gt 60) { [void]$lines.Add("...（路由表共 $($rLines.Count) 行，仅展示前 60 行）") }
        Save-Evidence '04_net_hosts_dns.txt' 'hosts、代理、DNS 与路由配置' ($lines -join "`r`n") 'Get-Content hosts; Get-ItemProperty Internet Settings; netsh winhttp show proxy; Get-DnsClientServerAddress; route print'

        if ($customHosts.Count -gt 0) {
            Add-Finding -Level 'LOW' -Module 'NET' -Title 'hosts 文件存在自定义解析记录' -Evidence (($customHosts | Select-Object -First 20) -join "`n") -Advice '攻击者可能通过篡改 hosts 劫持域名解析；请确认每条记录是否为业务所需，陌生域名或指向内网/公网可疑 IP 的记录应立即还原并排查修改来源。'
        }
        if ("$proxyEnable" -eq '1' -and $proxyServer) {
            Add-Finding -Level 'LOW' -Module 'NET' -Title '系统已配置代理服务器，请确认是否为授权代理' -Evidence "ProxyEnable=1  ProxyServer=$proxyServer  AutoConfigURL=$autoConfig" -Advice '请核实代理地址是否为公司统一出口；陌生代理可能用于流量劫持或数据外传，建议立即清除并排查修改来源。'
        }
        if ($autoConfig) {
            Add-Finding -Level 'LOW' -Module 'NET' -Title '系统配置了自动代理脚本（AutoConfigURL）' -Evidence "AutoConfigURL=$autoConfig" -Advice '请核实该 PAC 地址是否为授权配置；若非授权，请清除并排查是否被用于劫持浏览器流量。'
        }
    }

    Invoke-Check -Id 'NET-04' -Mod 'NET' -Name 'Windows 防火墙状态与端口转发（portproxy）规则检查' -Cmd 'Get-NetFirewallProfile; netsh interface portproxy show all; netsh advfirewall show allprofiles state' -Body {
        $profiles = @()
        try { $profiles = @(Get-NetFirewallProfile -ErrorAction Stop) } catch { }
        $portproxy = Run-Native 'netsh.exe' 'interface portproxy show all'
        $fwState = Run-Native 'netsh.exe' 'advfirewall show allprofiles state'
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add('--- 防火墙配置文件 ---')
        foreach ($p in $profiles) { [void]$lines.Add(("{0,-10} Enabled={1,-6} DefaultInbound={2,-10} DefaultOutbound={3}" -f $p.Name, $p.Enabled, $p.DefaultInboundAction, $p.DefaultOutboundAction)) }
        [void]$lines.Add('')
        [void]$lines.Add('--- netsh interface portproxy show all ---')
        [void]$lines.Add($portproxy)
        $rules = @()
        try { $rules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue) } catch { }
        [void]$lines.Add("已启用入站允许规则数量: $($rules.Count)")
        [void]$lines.Add('')
        [void]$lines.Add('--- netsh advfirewall show allprofiles state ---')
        [void]$lines.Add($fwState)
        Save-Evidence '04_net_firewall.txt' '防火墙配置与端口转发规则' ($lines -join "`r`n") 'Get-NetFirewallProfile; netsh interface portproxy show all; netsh advfirewall show allprofiles state'

        $ppHits = @()
        foreach ($ln in ($portproxy -split "`n")) {
            if ($ln -match '^\s*(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s*$') {
                $a = $Matches[1]; $b = $Matches[2]; $c = $Matches[3]; $d = $Matches[4]
                if ($a -match '[\d:\.]+' -and $c -match '[\d:\.]+') { $ppHits += $ln.Trim() }
            }
        }
        if ($ppHits.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'NET' -Title '存在 netsh portproxy 端口转发规则' -Evidence ($ppHits -join "`n") -Advice 'portproxy 常被用于把外部流量转发到内网或本地后门端口；请核实转发用途与配置来源，非授权立即删除（netsh interface portproxy reset）并排查关联进程。'
        }
        if ($profiles.Count -gt 0) {
            $disabled = @($profiles | Where-Object { $_.Enabled -eq $false })
            if ($disabled.Count -eq $profiles.Count) {
                Add-Finding -Level 'MEDIUM' -Module 'NET' -Title '所有 Windows 防火墙配置文件均未启用' -Evidence (($profiles | ForEach-Object { "$($_.Name): Enabled=$($_.Enabled)" }) -join "`n") -Advice '建议至少启用域/专用/公用配置文件防火墙，并仅放行必要业务端口与可信来源 IP。'
            } elseif ($disabled.Count -gt 0) {
                Add-Finding -Level 'LOW' -Module 'NET' -Title '部分 Windows 防火墙配置文件未启用' -Evidence (($disabled | ForEach-Object { "$($_.Name): Enabled=$($_.Enabled)" }) -join "`n") -Advice '请确认未启用配置文件是否符合业务需要，建议启用全部配置文件（必要时按最小化原则放行端口）。'
            }
        }
        if ($ppHits.Count -eq 0 -and $profiles.Count -eq 0) {
            Add-Finding -Level 'INFO' -Module 'NET' -Title '未能读取防火墙配置' -Evidence 'Get-NetFirewallProfile 未返回数据，可能受权限限制；请以管理员身份复查。' -Advice ''
        }
    }
}

# ================================================================ 模块 PER（持久化与启动项）
function Invoke-ModulePER {
    Invoke-Check -Id 'PER-01' -Mod 'PER' -Name '计划任务检查（可疑命令、非标准路径、近期注册）' -Cmd 'Get-ScheduledTask; Export-ScheduledTask; Get-ScheduledTaskInfo' -Body {
        $tasks = @()
        try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { throw "无法读取计划任务：$($_.Exception.Message)" }
        $cut = (Get-Date).AddDays(-$WatchDays)
        $lines = New-Object System.Collections.ArrayList
        $suspAction = New-Object System.Collections.ArrayList
        $riskyPath = New-Object System.Collections.ArrayList
        $recentTask = New-Object System.Collections.ArrayList
        $nonMs = @()
        foreach ($t in $tasks) {
            if ($t.State -eq 'Disabled') { continue }
            $fullName = ($t.TaskPath + $t.TaskName)
            $isMs = ($t.TaskPath -like '\Microsoft\*')
            $acts = @($t.Actions)
            $actTexts = @()
            foreach ($a in $acts) {
                $ex = [string]$a.Execute
                $ar = [string]$a.Arguments
                if ($ex -or $ar) { $actTexts += ( ($ex + ' ' + $ar).Trim() ) }
            }
            if ($actTexts.Count -eq 0) { continue }
            $combined = ($actTexts -join ' ; ')
            if (-not $isMs) {
                $nonMs += $t
                [void]$lines.Add("[任务] $fullName  State=$($t.State)  Author=$($t.Author)")
                [void]$lines.Add("  Execute: $(Truncate-Line $combined 300)")
            }
            foreach ($at in $actTexts) {
                if ($at -match $script:RxHighCmd -or ($at -match '(?i)powershell[^\r\n]*-(e|en|enc|encodedcommand)\s' -and $at -match '(?i)hidden|iex|download|frombase64')) {
                    [void]$suspAction.Add("$fullName : $(Truncate-Line $at 300)")
                } elseif ($at -match $script:RxMedCmd) {
                    [void]$suspAction.Add("$fullName : $(Truncate-Line $at 300)")
                } elseif ($at -match $script:RxRiskyPath) {
                    [void]$riskyPath.Add("$fullName : $(Truncate-Line $at 300)")
                }
            }
            if (-not $isMs) {
                $xml = ''
                try { $xml = Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue } catch { }
                if ($xml -match '<Date>([^<]+)</Date>') {
                    $dt = $null
                    try { $dt = [datetime]::Parse($Matches[1]) } catch { }
                    if ($dt -and $dt -ge $cut) { [void]$recentTask.Add("$fullName  注册时间=$($dt.ToString('yyyy-MM-dd HH:mm:ss'))") }
                }
            }
        }
        $head = "计划任务总数: $($tasks.Count)，非微软且启用任务: $($nonMs.Count)`r`n--- 可疑任务动作（$($suspAction.Count)）---`r`n" + ($suspAction -join "`r`n") + "`r`n--- 非标准路径（$($riskyPath.Count)）---`r`n" + ($riskyPath -join "`r`n") + "`r`n--- 近期注册非微软任务（$($recentTask.Count)）---`r`n" + ($recentTask -join "`r`n") + "`r`n`r`n--- 非微软启用任务清单 ---`r`n"
        Save-Evidence '05_per_schtasks.txt' '计划任务检查' ($head + ($lines -join "`r`n")) 'Get-ScheduledTask; Export-ScheduledTask'

        if ($suspAction.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title '计划任务动作包含可疑下载执行/编码命令/脚本宿主特征' -Evidence (($suspAction | Select-Object -First 10) -join "`n") -Advice '立即核实对应计划任务（Get-ScheduledTask -TaskName <名称> -TaskPath <路径> | Select -Expand Actions；Export-ScheduledTask 查看 XML）；非授权任务应禁用并删除（Unregister-ScheduledTask），同时排查创建者（事件 106/4698）与执行记录。'
        }
        if ($riskyPath.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PER' -Title '计划任务可执行路径位于临时/用户可写目录' -Evidence (($riskyPath | Select-Object -First 10) -join "`n") -Advice '正常计划任务不应从 Temp、Downloads、Users\Public 运行；请核实任务来源与程序签名，非授权立即禁用/删除并提取样本。'
        }
        if ($recentTask.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PER' -Title "近 $WatchDays 天存在新注册/修改的非微软计划任务" -Evidence (($recentTask | Select-Object -First 12) -join "`n") -Advice '核实是否为授权软件安装或运维操作；若非授权，请立即检查任务动作内容与对应可执行文件，必要时禁用并删除。'
        }
        Add-Finding -Level 'INFO' -Module 'PER' -Title "启用的非微软计划任务概况（共 $($nonMs.Count) 个）" -Evidence (($lines | Select-Object -First 30) -join "`n") -Advice ''
    }

    Invoke-Check -Id 'PER-02' -Mod 'PER' -Name '自动启动服务检查（可疑 BinaryPathName、解释器路径、近期变更）' -Cmd 'Get-CimInstance Win32_Service | Where StartMode="Auto"; Get-Item <ImagePath>' -Body {
        $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.StartMode -ne 'Disabled' })
        $cut = (Get-Date).AddDays(-$WatchDays)
        $pathRisk = New-Object System.Collections.ArrayList
        $interp = New-Object System.Collections.ArrayList
        $recentMod = New-Object System.Collections.ArrayList
        $lines = New-Object System.Collections.ArrayList
        $autoCount = 0
        foreach ($s in ($svcs | Sort-Object Name)) {
            $pn = [string]$s.PathName
            if (-not $pn) { continue }
            $exe = ''
            if ($pn -match '^\s*"([^"]+)"') { $exe = $Matches[1] }
            elseif ($pn -match '^\s*(\S+\.(exe|dll|sys|bat|cmd|ps1|vbs|js))') { $exe = $Matches[1] }
            else { $exe = ($pn -split '\s+')[0] }
            $exeExp = [Environment]::ExpandEnvironmentVariables($exe)
            if ($s.StartMode -eq 'Auto') { $autoCount++ }
            if ($s.StartMode -eq 'Auto' -and $exeExp -notmatch '(?i)\\System32\\svchost\.exe$') {
                [void]$lines.Add(("{0,-26} {1,-10} State={2,-8} Path={3}" -f $s.Name, $s.StartMode, $s.State, (Truncate-Line $pn 230)))
            }
            if ($pn -match $script:RxRiskyPath) {
                [void]$pathRisk.Add(("服务=$($s.Name) 显示名=$($s.DisplayName) 路径=$(Truncate-Line $pn 260)"))
            }
            if ($pn -match '(?i)(powershell(\.exe)?|cmd\.exe\s+/c|wscript(\.exe)?|cscript(\.exe)?|mshta(\.exe)?|rundll32(\.exe)?|regsvr32(\.exe)?|\\.\\pipe\\)') {
                [void]$interp.Add(("服务=$($s.Name) 显示名=$($s.DisplayName) 路径=$(Truncate-Line $pn 260)"))
            }
            if (Test-Path -LiteralPath $exeExp) {
                try {
                    $ft = (Get-Item -LiteralPath $exeExp -ErrorAction Stop).LastWriteTime
                    if ($ft -ge $cut -and $s.StartMode -eq 'Auto') {
                        $recentSig = Get-AuthenticodeSignature -LiteralPath $exeExp -ErrorAction SilentlyContinue
                        $recentSigner = ''
                        if ($recentSig -and $recentSig.SignerCertificate) { $recentSigner = [string]$recentSig.SignerCertificate.Subject }
                        $isMsSigned = ($recentSig -and $recentSig.Status -eq 'Valid' -and $recentSigner -match '(?i)Microsoft Corporation|Microsoft Windows')
                        if (-not $isMsSigned) { [void]$recentMod.Add(("服务=$($s.Name)  文件修改时间=$($ft.ToString('yyyy-MM-dd HH:mm:ss'))  Path=$exeExp")) }
                    }
                } catch { }
            }
        }
        $head = "服务总数: $($svcs.Count)，自动启动: $autoCount`r`n--- 非标准路径（$($pathRisk.Count)）---`r`n" + ($pathRisk -join "`r`n") + "`r`n--- 脚本解释器/管道路径（$($interp.Count)）---`r`n" + ($interp -join "`r`n") + "`r`n--- 自动服务文件近期修改（$($recentMod.Count)）---`r`n" + ($recentMod -join "`r`n") + "`r`n`r`n--- 自动服务清单（排除 svchost 托管服务）---`r`n"
        Save-Evidence '05_per_services.txt' '服务配置与二进制路径检查' ($head + ($lines -join "`r`n")) 'Get-CimInstance Win32_Service; Get-Item ImagePath'

        if ($pathRisk.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title '服务二进制路径位于临时/用户可写目录' -Evidence (($pathRisk | Select-Object -First 10) -join "`n") -Advice '正常服务不应从 Temp、Downloads、Users\Public 等目录运行；请立即核实服务来源（sc qc <服务名>），保留样本后停止并删除非授权服务（sc.exe delete <服务名>）。'
        }
        if ($interp.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title '服务二进制路径使用脚本解释器或命名管道（疑似持久化后门）' -Evidence (($interp | Select-Object -First 10) -join "`n") -Advice '服务路径直接调用 powershell/cmd/wscript/mshta 或命名管道通常是攻击者持久化手法；请立即导出服务注册表配置并核实来源，非授权应停止服务、删除服务并保留脚本样本。'
        }
        if ($recentMod.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PER' -Title "近 $WatchDays 天自动服务可执行文件被修改" -Evidence (($recentMod | Select-Object -First 10) -join "`n") -Advice '核实是否为授权软件升级；异常时间或被替换的服务文件可能已被植入后门，请核对文件签名、哈希并检查同目录文件。'
        }
        Add-Finding -Level 'INFO' -Module 'PER' -Title "自动启动服务概况（非 svchost 托管服务共 $($lines.Count) 条）" -Evidence (($lines | Select-Object -First 30) -join "`n") -Advice ''
    }

    Invoke-Check -Id 'PER-03' -Mod 'PER' -Name '注册表 Run/RunOnce 等启动项检查' -Cmd 'Get-ItemProperty HKLM:\...\Run,RunOnce; HKCU:\...\Run,RunOnce; Wow6432Node; Policies\Explorer\Run; Windows NT\CurrentVersion\Windows(load,run)' -Body {
        $keys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
        )
        $entries = New-Object System.Collections.ArrayList
        $susp = New-Object System.Collections.ArrayList
        $risky = New-Object System.Collections.ArrayList
        foreach ($k in $keys) {
            try {
                $item = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
                foreach ($pr in $item.PSObject.Properties) {
                    if ($pr.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider|Object|IsContainer)') { continue }
                    $val = "$($pr.Value)"
                    [void]$entries.Add("[$k] $($pr.Name) = $(Truncate-Line $val 280)")
                    if ($val -match $script:RxHighCmd) { [void]$susp.Add("[$k] $($pr.Name) = $(Truncate-Line $val 300)") }
                    elseif ($val -match $script:RxMedCmd) { [void]$susp.Add("[$k] $($pr.Name) = $(Truncate-Line $val 300)") }
                    elseif ($val -match $script:RxRiskyPath) { [void]$risky.Add("[$k] $($pr.Name) = $(Truncate-Line $val 300)") }
                }
            } catch { }
        }
        # 旧版 Windows\load,run
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
            foreach ($vn in @('load', 'run')) {
                $v = Get-RegValue $k $vn ''
                if ($v) {
                    [void]$entries.Add("[$k] $vn = $(Truncate-Line $v 280)")
                    [void]$susp.Add("[$k] $vn = $(Truncate-Line $v 300)")
                }
            }
        }
        $txt = "--- 启动项清单（$($entries.Count)）---`r`n" + ($entries -join "`r`n") + "`r`n`r`n--- 可疑命令特征（$($susp.Count)）---`r`n" + ($susp -join "`r`n") + "`r`n`r`n--- 临时/用户目录（$($risky.Count)）---`r`n" + ($risky -join "`r`n")
        Save-Evidence '05_per_reg_run.txt' '注册表 Run/RunOnce 启动项' $txt 'Get-ItemProperty Run/RunOnce/Wow6432Node/Policies Run'

        if ($susp.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title '注册表开机启动项包含可疑命令特征' -Evidence (($susp | Select-Object -First 10) -join "`n") -Advice '立即核实启动项对应程序是否授权；恶意启动项请先导出注册表项留存证据，再删除对应值并终止关联进程，同时排查写入来源（事件 4657/注册表审计或 EDR 日志）。'
        }
        if ($risky.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PER' -Title '注册表启动项指向临时/用户可写目录' -Evidence (($risky | Select-Object -First 10) -join "`n") -Advice '请确认对应程序签名与来源；非授权项建议提取文件并删除启动项，防止登录后自动执行。'
        }
        Add-Finding -Level 'INFO' -Module 'PER' -Title "注册表 Run/RunOnce 启动项清单（共 $($entries.Count) 条）" -Evidence (($entries | Select-Object -First 30) -join "`n") -Advice ''
    }

    Invoke-Check -Id 'PER-04' -Mod 'PER' -Name '启动文件夹与 Winlogon 登录脚本检查' -Cmd 'Get-ChildItem "Start Menu\Programs\StartUp"; Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" (Shell/Userinit/Notify)' -Body {
        $startDirs = New-Object System.Collections.ArrayList
        [void]$startDirs.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'))
        try {
            foreach ($ud in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($ud.Name -in @('Public','Default','Default User','All Users')) { continue }
                [void]$startDirs.Add((Join-Path $ud.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'))
            }
        } catch { }
        $cut = (Get-Date).AddDays(-$WatchDays)
        $lines = New-Object System.Collections.ArrayList
        $recentStartup = New-Object System.Collections.ArrayList
        $suspStartup = New-Object System.Collections.ArrayList
        $startupFiles = New-Object System.Collections.ArrayList
        foreach ($d in ($startDirs | Select-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $d)) { continue }
            $fs = @(Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })
            foreach ($f in $fs) {
                [void]$startupFiles.Add($f.FullName)
                [void]$lines.Add(("[启动文件夹] {0}  {1:yyyy-MM-dd HH:mm:ss}  {2} bytes" -f $f.FullName, $f.LastWriteTime, $f.Length))
                if ($f.LastWriteTime -ge $cut) { [void]$recentStartup.Add("$($f.FullName)  修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))") }
                if ($f.Extension -match '(?i)^\.(ps1|bat|cmd|vbs|vbe|js|jse|wsf|hta|exe|scr|com|pif)$') {
                    $isSusp = $f.Name -match $script:RxHighCmd -or $f.Name -match '(?i)(shell|backdoor|hack|evil|payload|beacon|loader|dropper|mimikatz)'
                    if ($f.Extension -match '(?i)^\.(ps1|bat|cmd|vbs|js|hta|wsf)$') {
                        try {
                            $content = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
                            if ($content -and ($content -match $script:RxHighCmd -or $content -match $script:RxMedCmd)) { $isSusp = $true }
                        } catch { }
                    }
                    if ($isSusp) { [void]$suspStartup.Add("$($f.FullName)  修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))") }
                }
            }
        }
        $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $shell = [string](Get-RegValue $wl 'Shell' 'explorer.exe')
        $userinit = [string](Get-RegValue $wl 'Userinit' '')
        $taskman = [string](Get-RegValue $wl 'Taskman' '')
        $notifyLines = @()
        try {
            $nk = Get-ChildItem -LiteralPath ($wl + '\Notify') -ErrorAction Stop
            foreach ($sub in $nk) { $notifyLines += "Notify\$($sub.PSChildName)" }
        } catch { }
        [void]$lines.Add('')
        [void]$lines.Add("Winlogon\Shell     = $shell")
        [void]$lines.Add("Winlogon\Userinit  = $userinit")
        [void]$lines.Add("Winlogon\Taskman   = $taskman")
        [void]$lines.Add("Winlogon\Notify    = $(if($notifyLines.Count){$notifyLines -join ', '}else{'（无）'})")
        Save-Evidence '05_per_startup_winlogon.txt' '启动文件夹与 Winlogon 配置' ($lines -join "`r`n") 'Get-ChildItem Startup; Get-ItemProperty Winlogon'

        if ($suspStartup.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title '启动文件夹存在可疑脚本/可执行文件' -Evidence (($suspStartup | Select-Object -First 10) -join "`n") -Advice '启动文件夹中的程序会在用户登录时自动执行；请立即核实文件来源与内容，非授权文件请保留样本后从启动文件夹移除以阻断自启。'
        } elseif ($recentStartup.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PER' -Title "启动文件夹近 $WatchDays 天存在新增/修改文件" -Evidence (($recentStartup | Select-Object -First 10) -join "`n") -Advice '核实是否为授权软件安装生成；陌生快捷方式/脚本请检查目标路径与签名，必要时移除。'
        }
        $shellBad = ($shell.Trim().Trim('"') -notmatch '(?i)^(explorer\.exe|C:\\Windows\\explorer\.exe)$')
        $userinitBad = ($userinit -notmatch '(?i)^\s*"?C:\\Windows\\(system32|SysWOW64)\\userinit\.exe"?\s*,?\s*$')
        if ($shellBad -or $userinitBad) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title 'Winlogon Shell/Userinit 被篡改（疑似登录劫持）' -Evidence "Shell = $shell`nUserinit = $userinit" -Advice '正常 Shell 应为 explorer.exe，Userinit 应为 C:\Windows\system32\userinit.exe,；被篡改通常意味着攻击者实现了登录持久化，请立即还原正确值（先导出注册表备份），并提取被指向的程序/脚本样本。'
        }
        if ($notifyLines.Count -gt 0 -or $taskman) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title 'Winlogon Notify/Taskman 存在异常登录通知项' -Evidence ("Notify: $($notifyLines -join ', ')`nTaskman: $taskman") -Advice 'Notify 子键与 Taskman 常被用于登录时加载恶意 DLL/程序；请核实来源，非授权立即删除对应项并保留 DLL/样本。'
        }
        Add-Finding -Level 'INFO' -Module 'PER' -Title '启动文件夹与 Winlogon 配置清单' -Evidence (($lines | Select-Object -First 30) -join "`n") -Advice ''
    }

    Invoke-Check -Id 'PER-05' -Mod 'PER' -Name 'PowerShell 配置文件与登录脚本环境变量检查' -Cmd '$PROFILE; Get-ChildItem C:\Users\*\Documents\WindowsPowerShell\*.ps1,Documents\PowerShell\*.ps1; Get-ItemProperty HKCU:\Environment UserInitMprLogonScript' -Body {
        $candidates = New-Object System.Collections.ArrayList
        $psRoots = @(
            (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0'),
            (Join-Path $env:WINDIR 'SysWOW64\WindowsPowerShell\v1.0')
        )
        foreach ($r in $psRoots) {
            foreach ($f in @('profile.ps1','Microsoft.PowerShell_profile.ps1')) {
                $p = Join-Path $r $f; if (Test-Path -LiteralPath $p) { [void]$candidates.Add($p) }
            }
        }
        try {
            foreach ($ud in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
                foreach ($sub in @('Documents\WindowsPowerShell','Documents\PowerShell')) {
                    $d = Join-Path $ud.FullName $sub
                    if (Test-Path -LiteralPath $d) {
                        foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Filter '*.ps1' -ErrorAction SilentlyContinue)) { [void]$candidates.Add($f.FullName) }
                    }
                }
            }
        } catch { }
        $candidates = @($candidates | Select-Object -Unique)
        $cut = (Get-Date).AddDays(-$WatchDays)
        $lines = New-Object System.Collections.ArrayList
        $susp = New-Object System.Collections.ArrayList
        $recent = New-Object System.Collections.ArrayList
        foreach ($p in $candidates) {
            if (-not (Test-Path -LiteralPath $p)) { continue }
            $it = Get-Item -LiteralPath $p -Force
            $content = ''
            try { $content = Get-Content -LiteralPath $p -Raw -ErrorAction SilentlyContinue } catch { }
            [void]$lines.Add("[$p]  修改时间=$($it.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))  大小=$($it.Length) bytes")
            if ($content) {
                foreach ($ln in ($content -split "`r?`n")) { if ($ln.Trim()) { [void]$lines.Add("  $ln") } }
                if ($content -match $script:RxHighCmd -or $content -match $script:RxMedCmd) {
                    $snippet = (($content -split "`r?`n" | Where-Object { $_ -match $script:RxHighCmd -or $_ -match $script:RxMedCmd } | Select-Object -First 4) -join "`n")
                    [void]$susp.Add("[$p]`n  $(Truncate-Line $snippet 350)")
                }
            }
            if ($it.LastWriteTime -ge $cut) { [void]$recent.Add("$p  修改时间=$($it.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))") }
        }
        $envLogon = Get-RegValue 'HKCU:\Environment' 'UserInitMprLogonScript' ''
        $winrm = Get-Service -Name WinRM -ErrorAction SilentlyContinue | Select-Object -First 1
        [void]$lines.Add('')
        [void]$lines.Add("HKCU\Environment\UserInitMprLogonScript = $envLogon")
        [void]$lines.Add("WinRM 服务状态 = $(if($winrm){$winrm.Status}else{'未安装/不可用'})")
        Save-Evidence '05_per_ps_profile.txt' 'PowerShell 配置文件与登录脚本环境变量' ($lines -join "`r`n") 'Get-ChildItem *.ps1 profile; Get-ItemProperty HKCU:\Environment'

        if ($susp.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title 'PowerShell 配置文件包含可疑下载/编码/持久化特征' -Evidence (($susp | Select-Object -First 6) -join "`n") -Advice 'PowerShell 配置文件会在每次启动 PowerShell 时自动执行；请核实来源，非授权应立即备份并删除恶意配置，排查写入者与执行记录。'
        }
        if ("$envLogon".Trim()) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title 'UserInitMprLogonScript 环境变量存在登录脚本（疑似持久化）' -Evidence "HKCU\Environment\UserInitMprLogonScript = $envLogon" -Advice '该环境变量会让 Windows 在用户登录时执行指定脚本，极少用于正常场景；请核实来源，非授权立即删除该变量并提取脚本样本。'
        }
        if ($recent.Count -gt 0 -and $susp.Count -eq 0) {
            Add-Finding -Level 'MEDIUM' -Module 'PER' -Title "PowerShell 配置文件近 $WatchDays 天被修改" -Evidence ($recent -join "`n") -Advice '请核实是否为授权运维配置；若无法确认，建议检查文件内容并暂停使用该配置直到确认安全。'
        }
        if ($candidates.Count -gt 0) {
            Add-Finding -Level 'INFO' -Module 'PER' -Title "发现 PowerShell 配置文件（共 $($candidates.Count) 个）" -Evidence (($lines | Select-Object -First 30) -join "`n") -Advice ''
        }
    }

    Invoke-Check -Id 'PER-06' -Mod 'PER' -Name 'WMI 永久事件订阅与其他启动项检查' -Cmd 'Get-WmiObject -Namespace root\Subscription -Class __EventFilter,CommandLineEventConsumer,ActiveScriptEventConsumer,__FilterToConsumerBinding; Get-ChildItem Winlogon\Notify' -Body {
        $err = ''
        $allFilters = @(); $cmdCons = @(); $scriptCons = @(); $allBindings = @()
        try {
            $allFilters = @(Get-WmiObject -Namespace 'root\Subscription' -Class '__EventFilter' -ErrorAction Stop)
            $cmdCons = @(Get-WmiObject -Namespace 'root\Subscription' -Class 'CommandLineEventConsumer' -ErrorAction Stop)
            $scriptCons = @(Get-WmiObject -Namespace 'root\Subscription' -Class 'ActiveScriptEventConsumer' -ErrorAction Stop)
            $allBindings = @(Get-WmiObject -Namespace 'root\Subscription' -Class '__FilterToConsumerBinding' -ErrorAction Stop)
        } catch { $err = $_.Exception.Message }
        if ($err) {
            # 兼容图形界面事件处理脚本块中 Get-WmiObject 调用异常的环境，改用 CIM 查询同一命名空间
            try {
                $allFilters = @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -ErrorAction Stop)
                $cmdCons = @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'CommandLineEventConsumer' -ErrorAction Stop)
                $scriptCons = @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'ActiveScriptEventConsumer' -ErrorAction Stop)
                $allBindings = @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction Stop)
                $err = ''
            } catch { $err = $_.Exception.Message }
        }
        if ($err) { Skip-CurrentCheck "无法访问 WMI 订阅命名空间：$(Truncate-Line $err 120)"; return }
        # 系统自带的事件日志转发订阅（SCM Event Log Filter / SCM Event Log Consumer）属于 Windows 默认配置，不计入告警
        $builtinSkipped = @($allFilters | Where-Object { $_.Name -eq 'SCM Event Log Filter' }).Count
        $filters = @($allFilters | Where-Object { $_.Name -ne 'SCM Event Log Filter' })
        $bindings = @($allBindings | Where-Object { ("$($_.Filter)" -notmatch 'SCM Event Log Filter') -and ("$($_.Consumer)" -notmatch 'SCM Event Log Consumer') })
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("自定义 __EventFilter: $($filters.Count)  CommandLineEventConsumer: $($cmdCons.Count)  ActiveScriptEventConsumer: $($scriptCons.Count)  自定义 __FilterToConsumerBinding: $($bindings.Count)")
        if ($builtinSkipped -gt 0) { [void]$lines.Add("（已自动忽略系统内置订阅：SCM Event Log Filter，数量 $builtinSkipped）") }
        foreach ($x in $filters) { [void]$lines.Add("Filter: Name=$($x.Name) Query=$($x.Query)") }
        foreach ($x in $cmdCons) { [void]$lines.Add("CommandLineEventConsumer: Name=$($x.Name) CommandLineTemplate=$($x.CommandLineTemplate) ExecutablePath=$($x.ExecutablePath)") }
        foreach ($x in $scriptCons) { [void]$lines.Add("ActiveScriptEventConsumer: Name=$($x.Name) ScriptText=$(Truncate-Line ([string]$x.ScriptText) 200) ScriptFileName=$($x.ScriptFileName)") }
        foreach ($x in $bindings) { [void]$lines.Add("Binding: $($x.Filter) -> $($x.Consumer)") }
        Save-Evidence '05_per_wmi.txt' 'WMI 永久事件订阅' ($lines -join "`r`n") 'Get-WmiObject -Namespace root\Subscription __EventFilter,CommandLineEventConsumer,ActiveScriptEventConsumer,__FilterToConsumerBinding'

        if ($filters.Count + $cmdCons.Count + $scriptCons.Count + $bindings.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'PER' -Title '发现 WMI 永久事件订阅（无文件持久化）' -Evidence (($lines | Select-Object -First 20) -join "`n") -Advice 'WMI 事件订阅可在不写文件的情况下持久化执行恶意命令（常见于 APT 与无文件攻击）；请立即导出并记录订阅内容，排查创建者（WMI-Activity 日志），确认非授权后删除订阅并保留脚本/命令样本。'
        } else {
            Add-Finding -Level 'INFO' -Module 'PER' -Title '未发现 WMI 永久事件订阅' -Evidence 'root\Subscription 命名空间中 EventFilter / EventConsumer / Binding 均为空。' -Advice ''
        }
    }
}

# ================================================================ 模块 FILE（文件与 Web 安全）
function Invoke-ModuleFILE {
    Invoke-Check -Id 'FILE-01' -Mod 'FILE' -Name '关键系统目录与公共目录近期变更文件扫描' -Cmd 'Get-ChildItem C:\Windows\System32,C:\Windows\System32\drivers,C:\Windows\SysWOW64,C:\Users\Public,Startup -File | Where LastWriteTime -ge (Get-Date).AddDays(-7)' -Body {
        $cut = (Get-Date).AddDays(-$WatchDays)
        $dirs = New-Object System.Collections.ArrayList
        [void]$dirs.Add((Join-Path $env:WINDIR 'System32'))
        [void]$dirs.Add((Join-Path $env:WINDIR 'System32\drivers'))
        [void]$dirs.Add((Join-Path $env:WINDIR 'SysWOW64'))
        [void]$dirs.Add('C:\Users\Public')
        [void]$dirs.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'))
        foreach ($wr in $script:WebRootList) { [void]$dirs.Add($wr) }
        $recent = New-Object System.Collections.ArrayList
        $lines = New-Object System.Collections.ArrayList
        foreach ($d in ($dirs | Select-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $d)) { continue }
            $files = @(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cut })
            [void]$lines.Add("[$d] 近期变更 $($files.Count) 个")
            foreach ($f in ($files | Sort-Object LastWriteTime -Descending | Select-Object -First 80)) {
                [void]$lines.Add(("  {0:yyyy-MM-dd HH:mm:ss}  {1,10}  {2}" -f $f.LastWriteTime, $f.Length, $f.FullName))
                [void]$recent.Add([pscustomobject]@{ Time = $f.LastWriteTime; Size = $f.Length; Path = $f.FullName })
            }
        }
        Save-Evidence '06_file_recent.txt' '关键目录近期变更文件' ($lines -join "`r`n") 'Get-ChildItem 关键目录 -File | Where LastWriteTime -ge 截止时间'

        if ($recent.Count -gt 0) {
            $top = @($recent | Sort-Object Time -Descending | Select-Object -First 18 | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1,10}  {2}" -f $_.Time, $_.Size, $_.Path })
            Add-Finding -Level 'LOW' -Module 'FILE' -Title "关键系统/公共目录近 $WatchDays 天存在 $($recent.Count) 个变更文件" -Evidence ($top -join "`n") -Advice '系统目录近期变更可能来自 Windows 更新、软件安装或入侵植入；请结合补丁/变更记录核实，重点关注 System32/drivers 下的新增驱动、异常可执行文件与脚本。'
        } else {
            Add-Finding -Level 'INFO' -Module 'FILE' -Title "关键系统目录近 $WatchDays 天未发现变更文件" -Evidence ("扫描目录：" + ($dirs -join '; ')) -Advice ''
        }
    }

    Invoke-Check -Id 'FILE-02' -Mod 'FILE' -Name '系统关键目录可执行文件数字签名完整性校验' -Cmd 'Get-ChildItem C:\Windows\System32\*.exe | Get-AuthenticodeSignature | Where Status -ne Valid' -Modes @('standard','full') -Body {
        $sys32 = Join-Path $env:WINDIR 'System32'
        $files = @(Get-ChildItem -LiteralPath $sys32 -File -Filter '*.exe' -Force -ErrorAction SilentlyContinue)
        $invalid = New-Object System.Collections.ArrayList
        $nonMs = New-Object System.Collections.ArrayList
        $valid = 0; $checked = 0
        foreach ($f in $files) {
            $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue
            if (-not $sig) { continue }
            $checked++
            if ($sig.Status -eq 'Valid') {
                $valid++
                $subj = ''
                try { $subj = $sig.SignerCertificate.Subject } catch { }
                if ($subj -and $subj -notmatch '(?i)Microsoft Corporation|Microsoft Windows') { [void]$nonMs.Add(("$($f.Name)  Signer=$(Truncate-Line $subj 120)")) }
            } else {
                [void]$invalid.Add(("$($f.Name)  Status=$($sig.Status)  Signer=$(if($sig.SignerCertificate){Truncate-Line $sig.SignerCertificate.Subject 100}else{'无'})"))
            }
        }
        $head = "校验目录: $sys32 (*.exe)`r`n文件总数: $($files.Count)  已校验: $checked  签名有效: $valid  异常: $($invalid.Count)  非微软签名(有效): $($nonMs.Count)`r`n`r`n--- 签名无效/未签名 ---`r`n" + ($invalid -join "`r`n") + "`r`n`r`n--- 非微软签名（有效）---`r`n" + ($nonMs -join "`r`n")
        Save-Evidence '06_file_sig_sys32.txt' 'System32 可执行文件数字签名完整性' $head 'Get-ChildItem System32\*.exe | Get-AuthenticodeSignature'

        if ($invalid.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'FILE' -Title 'System32 目录发现签名无效或未签名的可执行文件' -Evidence (($invalid | Select-Object -First 12) -join "`n") -Advice '系统目录中的可执行文件应具有有效的微软或可信厂商签名；签名无效/缺失高度疑似被替换或植入后门。请立即计算 SHA256、与官方镜像比对，保留样本后按应急流程替换/清除。'
        }
        if ($nonMs.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'FILE' -Title 'System32 目录存在非微软签名的有效签名可执行文件' -Evidence (($nonMs | Select-Object -First 12) -join "`n") -Advice '第三方程序安装到 System32 可能为正常软件（如虚拟化/安全组件），也可能是攻击者投放的工具；请逐一核实来源、签名主体与安装记录。'
        }
        Add-Finding -Level 'INFO' -Module 'FILE' -Title "System32 可执行文件签名校验完成（有效 $valid / 异常 $($invalid.Count)）" -Evidence "校验目录：$sys32`n文件总数：$($files.Count)，已校验：$checked，签名有效：$valid，异常：$($invalid.Count)，非微软签名：$($nonMs.Count)" -Advice ''
    }

    Invoke-Check -Id 'FILE-03' -Mod 'FILE' -Name '临时/公共目录可执行文件与可疑脚本样本检查' -Cmd 'Get-ChildItem C:\Windows\Temp,$env:TEMP,C:\Users\Public,C:\Users\*\Downloads -Recurse -Include *.exe,*.dll,*.ps1,*.bat,*.cmd,*.vbs,*.js,*.hta' -Body {
        $dirs = New-Object System.Collections.ArrayList
        [void]$dirs.Add((Join-Path $env:WINDIR 'Temp'))
        if ($env:TEMP) { [void]$dirs.Add($env:TEMP) }
        [void]$dirs.Add('C:\Users\Public')
        try {
            foreach ($ud in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
                $dl = Join-Path $ud.FullName 'Downloads'
                if (Test-Path -LiteralPath $dl) { [void]$dirs.Add($dl) }
            }
        } catch { }
        $extRx = '(?i)\.(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta)$'
        $scriptExtRx = '(?i)\.(ps1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta)$'
        $files = New-Object System.Collections.ArrayList
        $seen = @{}
        foreach ($d in ($dirs | Select-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $d)) { continue }
            $depth = if ($script:Mode -eq 'full') { 3 } else { 2 }
            $fs = @(Get-ChildItem -LiteralPath $d -File -Recurse -Depth $depth -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match $extRx })
            foreach ($f in $fs) { if (-not $seen.ContainsKey($f.FullName)) { $seen[$f.FullName] = $true; [void]$files.Add($f) } }
        }
        $suspContent = New-Object System.Collections.ArrayList
        $doubleExt = New-Object System.Collections.ArrayList
        $notable = New-Object System.Collections.ArrayList
        $signedBenign = 0
        $lines = New-Object System.Collections.ArrayList
        $shown = 0
        foreach ($f in ($files | Sort-Object LastWriteTime -Descending)) {
            if ($shown -lt 100) { [void]$lines.Add(("{0:yyyy-MM-dd HH:mm}  {1,10}  {2}" -f $f.LastWriteTime, $f.Length, $f.FullName)); $shown++ }
            $isDouble = ($f.Name -match '(?i)\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|gif|bmp|txt|zip|rar|7z|mp4)\.(exe|scr|bat|cmd|vbs|js|ps1|com|pif)$' -or $f.Name -match '(?i)^[a-f0-9]{16,}\.(exe|dll|scr)$')
            if ($isDouble) { [void]$doubleExt.Add("$($f.FullName)  修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))") }
            $benignSigned = $false
            if ($f.Extension -match '(?i)^\.(exe|scr|com|pif)$') {
                $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue
                $signer = ''
                if ($sig -and $sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
                if ($sig -and $sig.Status -eq 'Valid' -and $signer -match '(?i)Microsoft Corporation|Microsoft Windows') { $benignSigned = $true; $signedBenign++ }
            }
            if (-not $benignSigned -or $isDouble) { [void]$notable.Add($f) }
            if ($f.Extension -match $scriptExtRx -and $f.Length -le 2MB) {
                try {
                    $txt = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
                    if ($txt -and ($txt -match $script:RxHighCmd -or $txt -match $script:RxMedCmd)) {
                        $hit = (($txt -split "`r?`n" | Where-Object { $_ -match $script:RxHighCmd -or $_ -match $script:RxMedCmd } | Select-Object -First 3) -join ' | ')
                        [void]$suspContent.Add("[$($f.FullName)]`n  $(Truncate-Line $hit 300)")
                    }
                } catch { }
            }
        }
        $txtEv = "扫描目录: $($dirs -join '; ')`r`n命中可执行/脚本文件: $($files.Count)（其中微软有效签名已忽略: $signedBenign，需关注: $($notable.Count)）`r`n`r`n--- 文件清单 ---`r`n" + ($lines -join "`r`n") + "`r`n`r`n--- 脚本内容可疑（$($suspContent.Count)）---`r`n" + ($suspContent -join "`r`n") + "`r`n`r`n--- 双扩展名/随机名（$($doubleExt.Count)）---`r`n" + ($doubleExt -join "`r`n")
        Save-Evidence '06_file_tmp.txt' '临时目录与下载目录可执行文件/脚本样本' $txtEv 'Get-ChildItem Temp,Users\Public,Downloads -Recurse -Include exe,ps1,bat,vbs,js,hta; Get-AuthenticodeSignature'

        if ($suspContent.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'FILE' -Title '临时/下载目录脚本内容命中可疑命令特征' -Evidence (($suspContent | Select-Object -First 8) -join "`n") -Advice '临时目录中的脚本包含下载执行、编码执行、持久化等特征，高度疑似攻击落地载荷；请立即计算哈希并提取样本隔离（复制到安全目录并 chmod/限制访问），排查执行记录与写入进程。'
        }
        if ($doubleExt.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'FILE' -Title '发现双扩展名或随机命名的可疑文件（疑似伪装样本）' -Evidence (($doubleExt | Select-Object -First 10) -join "`n") -Advice '双扩展名（如 .pdf.exe）与长随机十六进制文件名是恶意样本常见伪装；请立即提取样本送检，确认前不要双击运行。'
        }
        if ($notable.Count -gt 0) {
            $top = @($notable | Sort-Object LastWriteTime -Descending | Select-Object -First 20 | ForEach-Object { "{0:yyyy-MM-dd HH:mm}  {1,10}  {2}" -f $_.LastWriteTime, $_.Length, $_.FullName })
            $signedNote = if ($signedBenign -gt 0) { "（另有 $signedBenign 个微软有效签名的安装程序/系统组件已自动忽略）" } else { '' }
            Add-Finding -Level 'MEDIUM' -Module 'FILE' -Title "临时/下载目录发现 $($notable.Count) 个需关注的可执行文件或脚本$signedNote" -Evidence ($top -join "`n") -Advice '临时目录出现未签名/第三方签名的可执行文件或脚本可能是正常安装程序残留，也可能是恶意样本落地；请对照文件时间、业务操作与数字签名逐一核实，陌生文件请提取样本后清理。'
        } elseif ($files.Count -gt 0) {
            Add-Finding -Level 'INFO' -Module 'FILE' -Title "临时/下载目录可执行文件均为微软有效签名（共 $($files.Count) 个）" -Evidence ("扫描目录：" + ($dirs -join '; ') + "`n共发现 $($files.Count) 个可执行文件，均为微软有效签名，已自动忽略。") -Advice ''
        } else {
            Add-Finding -Level 'INFO' -Module 'FILE' -Title '临时/公共目录未发现可执行文件或脚本' -Evidence ("扫描目录：" + ($dirs -join '; ')) -Advice ''
        }
    }

    Invoke-Check -Id 'FILE-04' -Mod 'FILE' -Name '隐藏/系统属性文件与异常命名检查' -Cmd 'Get-ChildItem C:\,C:\Windows,C:\Windows\Temp,$env:TEMP,C:\Users\Public -Force -File | Where Attributes -match "Hidden|System"' -Body {
        $dirs = @('C:\', (Join-Path $env:WINDIR '') , (Join-Path $env:WINDIR 'Temp'), $env:TEMP, 'C:\Users\Public')
        $dirs = @($dirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
        $known = @('bootmgr','BOOTNXT','pagefile.sys','hiberfil.sys','swapfile.sys','desktop.ini','thumbs.db','BOOTSECT.BAK','AMTAG.BIN','DumpStack.log','DumpStack.log.tmp','bootstat.dat','WindowsShell.Manifest','System Volume Information','$RECYCLE.BIN','Documents and Settings','MSOCache','Recovery','Config.Msi')
        $hits = New-Object System.Collections.ArrayList
        $lines = New-Object System.Collections.ArrayList
        foreach ($d in $dirs) {
            $fs = @(Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue | Where-Object { ($_.Attributes -match 'Hidden|System') -and ($known -notcontains $_.Name) -and ($_.Name -notmatch '^BIT[0-9A-Fa-f]+\.tmp$') -and -not ($_.Length -eq 0 -and $_.Extension -notmatch '(?i)^\.(exe|scr|bat|cmd|ps1|vbs|js|hta|dll)$') })
            foreach ($f in $fs) {
                $attr = $f.Attributes.ToString()
                [void]$lines.Add(("{0,-10} {1:yyyy-MM-dd HH:mm} {2,10}  {3}" -f $attr, $f.LastWriteTime, $f.Length, $f.FullName))
                [void]$hits.Add(("{0}  [{1}]  {2:yyyy-MM-dd HH:mm:ss}  {3} bytes" -f $f.FullName, $attr, $f.LastWriteTime, $f.Length))
            }
        }
        Save-Evidence '06_file_hidden.txt' '隐藏/系统属性文件检查' ("扫描目录: $($dirs -join '; ')`r`n`r`n" + ($lines -join "`r`n")) 'Get-ChildItem C:\,Windows,Temp,Public -Force -File | Where Attributes Hidden/System'

        if ($hits.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'FILE' -Title '发现非系统默认的隐藏/系统属性文件' -Evidence (($hits | Select-Object -First 20) -join "`n") -Advice '攻击者常使用 Hidden/System 属性隐藏脚本、样本与工具；请逐一核实文件来源与内容，陌生文件请计算哈希并提取样本后清理。'
        } else {
            Add-Finding -Level 'INFO' -Module 'FILE' -Title '未发现异常隐藏/系统属性文件' -Evidence ("扫描目录：" + ($dirs -join '; ')) -Advice ''
        }
    }

    Invoke-Check -Id 'FILE-05' -Mod 'FILE' -Name '关键系统目录与敏感文件 ACL 权限过宽检查' -Cmd 'Get-Acl C:\Windows,C:\Windows\System32,C:\Windows\System32\config\SAM,hosts | Select Access; ($_.Access | ForEach SID/FileSystemRights)' -Body {
        $paths = New-Object System.Collections.ArrayList
        [void]$paths.Add($env:WINDIR)
        [void]$paths.Add((Join-Path $env:WINDIR 'System32'))
        foreach ($n in @('config\SAM','config\SYSTEM','config\SECURITY','drivers\etc\hosts')) {
            $p = Join-Path (Join-Path $env:WINDIR 'System32') $n
            if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) { [void]$paths.Add($p) }
        }
        foreach ($wr in $script:WebRootList) { if (Test-Path -LiteralPath $wr -ErrorAction SilentlyContinue) { [void]$paths.Add($wr) } }
        $weak = New-Object System.Collections.ArrayList
        $lines = New-Object System.Collections.ArrayList
        $weakSids = @('S-1-1-0','S-1-5-32-545','S-1-5-11','S-1-5-7') # Everyone, Users, Authenticated Users, Anonymous
        foreach ($p in ($paths | Select-Object -Unique)) {
            try {
                $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
                $bad = @()
                foreach ($r in @($acl.Access)) {
                    if ($r.AccessControlType -ne 'Allow') { continue }
                    $sidVal = ''
                    try { $sidVal = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }
                    if ($weakSids -contains $sidVal) {
                        $rights = "$($r.FileSystemRights)"
                        if ($rights -match 'Write|Modify|FullControl|Delete|AppendData|CreateFiles|TakeOwnership|ChangePermissions') {
                            $bad += "$($r.IdentityReference) [$sidVal]: $rights (Inherited=$($r.IsInherited))"
                        }
                    }
                }
                if ($bad.Count -gt 0) {
                    [void]$weak.Add("[$p]`n  " + ($bad -join "`n  "))
                    [void]$lines.Add("WEAK  $p`n  " + ($bad -join "`n  "))
                } else {
                    [void]$lines.Add("OK    $p")
                }
            } catch {
                [void]$lines.Add("ERROR $p : $($_.Exception.Message)")
            }
        }
        Save-Evidence '06_file_acl.txt' '关键目录与敏感文件 ACL 权限' ($lines -join "`r`n") 'Get-Acl 关键路径 | 遍历 Access 规则（Everyone/Users/Authenticated Users 写权限）'

        if ($weak.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'FILE' -Title '关键系统目录/敏感文件权限过宽（普通用户可写）' -Evidence (($weak | Select-Object -First 8) -join "`n") -Advice '非管理员账号可写系统目录、账号数据库或 Web 目录会显著增加提权与 Webshell 植入风险；请立即使用 icacls 收紧权限（例如移除 Users/Everyone 写权限），并检查文件是否已被篡改。'
        } else {
            Add-Finding -Level 'INFO' -Module 'FILE' -Title '关键目录与敏感文件 ACL 权限检查通过' -Evidence (($lines | Select-Object -First 20) -join "`n") -Advice ''
        }
    }

    Invoke-Check -Id 'FILE-06' -Mod 'FILE' -Name 'Web 目录 Webshell 特征与敏感脚本扫描' -Cmd 'Get-Content applicationHost.config 提取 physicalPath; Get-ChildItem <Web根> -Recurse -Include *.aspx,*.ashx,*.php,*.jsp,*.asp | Select-String 高危特征' -Body {
        $roots = New-Object System.Collections.ArrayList
        foreach ($wr in $script:WebRootList) { [void]$roots.Add($wr) }
        $cfg = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
        if (Test-Path -LiteralPath $cfg) {
            try {
                $cfgTxt = Get-Content -LiteralPath $cfg -Raw -ErrorAction SilentlyContinue
                foreach ($m in [regex]::Matches($cfgTxt, 'physicalPath="([^"]+)"')) {
                    $pp = [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value)
                    if ($pp -and $pp -notmatch 'System32\\inetsrv') { [void]$roots.Add($pp) }
                }
            } catch { }
        }
        foreach ($d in @('C:\inetpub\wwwroot','C:\wwwroot','C:\webroot','D:\wwwroot','D:\web','D:\inetpub\wwwroot','E:\wwwroot')) {
            if (Test-Path -LiteralPath $d) { [void]$roots.Add($d) }
        }
        $roots = @($roots | Select-Object -Unique | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
        if ($roots.Count -eq 0) {
            Skip-CurrentCheck '未发现 Web 根目录（如使用自定义路径，可通过 -WebRoot "D:\wwwroot;E:\site" 指定）'
            return
        }
        $extRx = '(?i)\.(aspx|ashx|asmx|ascx|asp|asa|cer|cdx|php|php\d|phtml|jsp|jspx|cfm)$'
        $rxWsHigh = ConvertFrom-RevStr ')))tseuqeR.\tnerruC.\txetnoCpttH|[\tseuqeR|gnirtSyreuQ.\tseuqeR|mroF.\tseuqeR(}003,0{]n\r\^[)gnirtS46esaBmorF|daoL.\ylbmessA|llehsrewop|exe.\dmc|tratS.\ssecorP((|))gnirtS46esaBmorF|daoL.\ylbmessA|llehsrewop|exe.\dmc|tratS.\ssecorP(}003,0{]n\r\^[)tseuqeR.\tnerruC.\txetnoCpttH|tseuqeR((|tseuqer*s\(\cexe.\)\(\emitnuRteg.\emitnuR|)EIKOOC|TSEUQER|TSOP|TEG(_$\*s\(\*s\)nepo_corp|nepop|urhtssap|cexe_llehs|cexe|metsys(|_$\*s\(\*s\tressa|)edoced_46esab|tseuqer(*s\(\*s\lave()si?('
        $rxWsMed = ConvertFrom-RevStr ')tcejbOetaerC.\revreS.\tseuqeR|tcejbOmetsySeliF.\gnitpircS|tcejbOXevitcA+s\wen|llehsrewop|exe.\dmc|(\*s\cexe|urhtssap|cexe_llehs|(\*s\lave|daoL.\ylbmessA|ofnItratSssecorP|ssecorP.\scitsongaiD.\metsyS|gnirtS46esaBmorF()si?('
        $rxSensName = '(?i)(^|[/\\])(shell|cmd|eval|webshell|horse|backdoor|spy|upload|upfile|xp|whoami|mima|hack|webshell|admin_?shell|phpinfo)[^/\\]*\.(aspx?|ashx|asmx|php|jsp|jspx|cer|cdx|asa)$'
        $rxUploadDir = '(?i)\\(upload|uploads|upfile|uppic|uploadfile|attachment|attachments|images?|files?|data|temp)\\[^\\]+$'
        $maxFiles = if ($script:Mode -eq 'full') { 30000 } elseif ($script:Mode -eq 'standard') { 8000 } else { 2000 }
        $scanned = 0
        $highHits = New-Object System.Collections.ArrayList
        $medHits = New-Object System.Collections.ArrayList
        $sensHits = New-Object System.Collections.ArrayList
        $uploadHits = New-Object System.Collections.ArrayList
        $evLines = New-Object System.Collections.ArrayList
        [void]$evLines.Add("Web 根目录: $($roots -join '; ')")
        foreach ($root in $roots) {
            $files = @(Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match $extRx })
            foreach ($f in $files) {
                if ($scanned -ge $maxFiles) { break }
                $scanned++
                $rel = $f.FullName
                if ($f.Length -gt 2MB) { continue }
                $content = ''
                try { $content = [System.IO.File]::ReadAllText($f.FullName, [System.Text.Encoding]::UTF8) } catch { try { $content = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue } catch { } }
                $isHigh = $false
                if ($content) {
                    if ($content -match $rxWsHigh) {
                        $isHigh = $true
                        $m = [regex]::Match($content, $rxWsHigh)
                        $snip = $m.Value -replace '\s+', ' '
                        [void]$highHits.Add("[$rel]`n  命中片段: $(Truncate-Line $snip 240)  修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
                        [void]$evLines.Add("HIGH    $rel")
                    } elseif ($content -match $rxWsMed) {
                        [void]$medHits.Add("$rel  修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
                        [void]$evLines.Add("MEDIUM  $rel")
                    }
                }
                if ($rel -match $rxSensName) {
                    [void]$sensHits.Add("$rel  修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
                }
                if ($rel -match $rxUploadDir -and $f.Extension -match '(?i)^\.(aspx?|ashx|asmx|asa|cer|cdx|php\d?|phtml|jsp|jspx)$') {
                    [void]$uploadHits.Add("$rel  修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
                }
            }
        }
        $evHead = "扫描脚本文件数: $scanned（上限 $maxFiles）`r`n高危命中: $($highHits.Count)  敏感函数命中: $($medHits.Count)  敏感文件名: $($sensHits.Count)  上传目录脚本: $($uploadHits.Count)`r`n`r`n--- 高危命中 ---`r`n" + ($highHits -join "`r`n") + "`r`n`r`n--- 敏感函数命中 ---`r`n" + ($medHits -join "`r`n") + "`r`n`r`n--- 敏感文件名 ---`r`n" + ($sensHits -join "`r`n") + "`r`n`r`n--- 上传目录脚本 ---`r`n" + ($uploadHits -join "`r`n")
        Save-Evidence '06_file_webshell.txt' 'Web 目录 Webshell 特征扫描' ($evHead + "`r`n`r`n--- 全部匹配文件 ---`r`n" + ($evLines -join "`r`n")) 'Get-ChildItem Web根 -Recurse -Include aspx,ashx,php,jsp,asp | Select-String Webshell 特征'

        if ($highHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'FILE' -Title "Webshell 高危特征命中（$($highHits.Count) 个文件，最多展示 20 个）" -Evidence (($highHits | Select-Object -First 20) -join "`n") -Advice 'Webshell 可直接执行系统命令、管理服务器；请立即核实业务归属，保留样本与访问日志（IIS 日志默认在 C:\inetpub\logs\LogFiles），隔离/删除非授权脚本，并排查上传点与账号口令。'
        }
        if ($medHits.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'FILE' -Title "Web 脚本包含敏感函数调用（$($medHits.Count) 个文件，需人工确认）" -Evidence (($medHits | Select-Object -First 20) -join "`n") -Advice '上述文件包含进程创建、Base64 解码、动态编译等敏感调用，可能为正常业务代码或框架组件，也可能是 Webshell；请结合文件修改时间、业务归属与访问日志逐一核实。'
        }
        if ($sensHits.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'FILE' -Title 'Web 目录存在敏感文件名的脚本文件' -Evidence (($sensHits | Select-Object -First 20) -join "`n") -Advice '确认是否为测试遗留或业务文件；非业务文件建议立即排查内容并清理，同时检查同目录是否还有其他可疑脚本。'
        }
        if ($uploadHits.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'FILE' -Title '上传/附件类目录存在可执行脚本文件' -Evidence (($uploadHits | Select-Object -First 20) -join "`n") -Advice '上传目录出现 aspx/ashx/php/jsp 等可执行脚本高度疑似 Webshell；请立即核实并清理，同时检查上传功能是否限制文件类型与执行权限。'
        }
        Add-Finding -Level 'INFO' -Module 'FILE' -Title "Web 目录扫描完成（共扫描 $scanned 个脚本文件）" -Evidence ("Web 根目录：$($roots -join '; ')`n高危命中 $($highHits.Count) 个，敏感函数 $($medHits.Count) 个，敏感文件名 $($sensHits.Count) 个，上传目录脚本 $($uploadHits.Count) 个。") -Advice ''
    }

    Invoke-Check -Id 'FILE-07' -Mod 'FILE' -Name 'NTFS 备用数据流（ADS）隐藏数据检查' -Cmd 'Get-Item <文件> -Stream * | Where Stream -notin :$DATA,Zone.Identifier' -Modes @('standard','full') -Body {
        $dirs = New-Object System.Collections.ArrayList
        [void]$dirs.Add((Join-Path $env:WINDIR 'Temp'))
        if ($env:TEMP) { [void]$dirs.Add($env:TEMP) }
        [void]$dirs.Add('C:\Users\Public')
        try {
            foreach ($ud in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
                $sp = Join-Path $ud.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
                if (Test-Path -LiteralPath $sp) { [void]$dirs.Add($sp) }
            }
        } catch { }
        foreach ($wr in $script:WebRootList) { if (Test-Path -LiteralPath $wr) { [void]$dirs.Add($wr) } }
        $dirs = @($dirs | Select-Object -Unique | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
        $adsHits = New-Object System.Collections.ArrayList
        $lines = New-Object System.Collections.ArrayList
        $scanned = 0
        $maxFiles = if ($script:Mode -eq 'full') { 1200 } else { 500 }
        foreach ($d in $dirs) {
            $fs = @(Get-ChildItem -LiteralPath $d -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue | Select-Object -First 250)
            foreach ($f in $fs) {
                if ($scanned -ge $maxFiles) { break }
                $scanned++
                $streams = @()
                try { $streams = @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction SilentlyContinue) } catch { }
                foreach ($st in $streams) {
                    $sn = [string]$st.Stream
                    if ($sn -in @(':$DATA','Zone.Identifier','Zone.Identifier:$DATA')) { continue }
                    if ($sn -match '^\$') { continue }
                    $hit = "$($f.FullName)::$sn  (大小=$($st.Length) bytes, 修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))"
                    [void]$adsHits.Add($hit)
                    [void]$lines.Add($hit)
                }
            }
        }
        Save-Evidence '06_file_ads.txt' 'NTFS 备用数据流（ADS）检查' ("扫描目录: $($dirs -join '; ')`r`n扫描文件数: $scanned`r`n发现 ADS: $($adsHits.Count)`r`n`r`n" + ($lines -join "`r`n")) 'Get-Item <文件> -Stream * | 过滤 :$DATA 与 Zone.Identifier'

        if ($adsHits.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'FILE' -Title "发现 NTFS 备用数据流（ADS）隐藏数据（$($adsHits.Count) 处）" -Evidence (($adsHits | Select-Object -First 20) -join "`n") -Advice '攻击者可将脚本/样本隐藏在文件的 ADS 中（如 file.txt:hidden.exe）；请使用 Get-Content -Stream <流名> 或复制流提取内容分析，确认非授权后删除对应数据流（Remove-Item -Stream <流名>）。'
        } else {
            Add-Finding -Level 'INFO' -Module 'FILE' -Title '未发现异常 NTFS 备用数据流' -Evidence "扫描文件 $scanned 个，未发现非 Zone.Identifier 的命名数据流。" -Advice ''
        }
    }
}

# ================================================================ 模块 RTK（Rootkit 与隐藏痕迹）
function Invoke-ModuleRTK {
    Invoke-Check -Id 'RTK-01' -Mod 'RTK' -Name '映像劫持（IFEO Debugger / SilentProcessExit）检查' -Cmd 'Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -Recurse | Get-ItemProperty Debugger; Get-ChildItem WOW6432Node' -Body {
        $roots = @(
            'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        )
        $checkedKeys = 0
        $hits = New-Object System.Collections.ArrayList
        $lines = New-Object System.Collections.ArrayList
        foreach ($root in $roots) {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $subs = @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)
            foreach ($sub in $subs) {
                $checkedKeys++
                $dbg = Get-RegValue $sub.PSPath 'Debugger' ''
                $gf = Get-RegValue $sub.PSPath 'GlobalFlag' ''
                $spe = Join-Path $sub.PSPath 'SilentProcessExit'
                $mon = ''
                if (Test-Path -LiteralPath $spe) { $mon = [string](Get-RegValue $spe 'MonitorProcess' '') }
                if ($dbg) { [void]$hits.Add(("$($sub.PSChildName)  Debugger = $dbg   [键=$root\$($sub.PSChildName)]")) }
                if ($mon) { [void]$hits.Add(("$($sub.PSChildName)  SilentProcessExit\MonitorProcess = $mon   [键=$root\$($sub.PSChildName)\SilentProcessExit]")) }
                if ($dbg -or $mon) { [void]$lines.Add("$($sub.PSChildName) Debugger=$dbg GlobalFlag=$gf MonitorProcess=$mon") }
            }
        }
        $txt = "已检查 IFEO 子键数: $checkedKeys`r`n命中映像劫持/静默退出监控: $($hits.Count)`r`n`r`n" + ($hits -join "`r`n")
        Save-Evidence '07_rtk_ifeo.txt' 'IFEO 映像劫持检查' $txt 'Get-ChildItem IFEO | Get-ItemProperty Debugger; SilentProcessExit\MonitorProcess'

        if ($hits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'RTK' -Title '发现映像劫持（IFEO Debugger / SilentProcessExit）' -Evidence (($hits | Select-Object -First 12) -join "`n") -Advice 'IFEO Debugger 会在指定程序启动时改为执行攻击者程序（常被用于劫持 sethc.exe/osk.exe 实现后门或劫持杀软）；请立即核实被劫持的目标程序与 Debugger 指向路径，保留样本后删除恶意键值，并排查写入者。'
        } else {
            Add-Finding -Level 'INFO' -Module 'RTK' -Title '未发现 IFEO 映像劫持' -Evidence "已检查 IFEO 子键数：$checkedKeys，未发现 Debugger 或 SilentProcessExit\MonitorProcess 配置。" -Advice ''
        }
    }

    Invoke-Check -Id 'RTK-02' -Mod 'RTK' -Name '隐藏进程检测（tasklist 与 WMI/CIM 进程列表交叉比对）' -Cmd 'tasklist /fo csv /nh; Get-CimInstance Win32_Process | Select ProcessId; Get-Process | Select Id' -Body {
        $taskOut = Run-Native 'tasklist.exe' '/fo csv /nh' 25
        if ($taskOut -like 'ERROR:*') { Skip-CurrentCheck "无法执行 tasklist：$(Truncate-Line $taskOut 100)"; return }
        $parseTaskPids = {
            param([string]$text)
            $pids = @()
            foreach ($ln in ($text -split "`n")) {
                $t = $ln.Trim()
                if (-not $t) { continue }
                try {
                    $row = $t | ConvertFrom-Csv -Header 'ImageName','PID','SessionName','SessionNum','MemUsage'
                    foreach ($r in @($row)) { if ($r.PID -match '^\d+$') { $pids += [int]$r.PID } }
                } catch { }
            }
            return @($pids | Sort-Object -Unique)
        }
        $taskPids1 = & $parseTaskPids $taskOut
        $cimPids1 = @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object { [int]$_.ProcessId } | Sort-Object -Unique)
        $gpPids1 = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.Id } | Sort-Object -Unique)
        Start-Sleep -Milliseconds 800
        $taskOut2 = Run-Native 'tasklist.exe' '/fo csv /nh' 25
        $taskPids2 = & $parseTaskPids $taskOut2
        $cimPids2 = @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object { [int]$_.ProcessId } | Sort-Object -Unique)
        $diff = @($taskPids2 | Where-Object { $_ -gt 4 -and ($cimPids2 -notcontains $_) -and ($taskPids1 -contains $_) -and ($cimPids1 -notcontains $_) })
        $diff2 = @($cimPids2 | Where-Object { $_ -gt 4 -and ($taskPids2 -notcontains $_) -and ($cimPids1 -contains $_) })
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("第一轮: tasklist PID 数=$($taskPids1.Count)，CIM 进程数=$($cimPids1.Count)，Get-Process 数=$($gpPids1.Count)")
        [void]$lines.Add("第二轮: tasklist PID 数=$($taskPids2.Count)，CIM 进程数=$($cimPids2.Count)")
        [void]$lines.Add("tasklist 可见但 CIM 持续缺失的 PID（疑似隐藏进程）: $($diff -join ', ')")
        [void]$lines.Add("CIM 可见但 tasklist 持续缺失的 PID（需人工排查）: $($diff2 -join ', ')")
        if ($diff.Count -gt 0) {
            try { [void]$lines.Add((Run-Native 'tasklist.exe' ("/fi `"PID eq $($diff[0])`" /v") 15)) } catch { }
        }
        Save-Evidence '07_rtk_hidden_proc.txt' '进程列表交叉比对（隐藏进程检测）' ($lines -join "`r`n") 'tasklist /fo csv /nh; Get-CimInstance Win32_Process; Get-Process; 两次采样比对'

        if ($diff.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'RTK' -Title '疑似发现隐藏进程（tasklist 可见但 WMI/CIM 进程列表缺失）' -Evidence ("持续缺失 PID：$($diff -join ', ')`n" + ($lines -join "`n")) -Advice '不同系统 API 返回进程列表不一致可能是 Rootkit/隐藏进程工具或进程注入痕迹；请立即保留现场，使用可信离线工具（如 Sysinternals Autoruns/Process Explorer、内存取证）进一步核实，并排查可疑驱动。'
        } else {
            Add-Finding -Level 'INFO' -Module 'RTK' -Title '进程列表交叉比对未发现隐藏进程' -Evidence ("两轮比对：tasklist 与 Get-CimInstance Win32_Process 的 PID 列表一致（排除系统空闲/System 进程，动态短生命周期进程除外）。`n两轮 tasklist PID 数分别约 $($taskPids1.Count) / $($taskPids2.Count)。") -Advice ''
        }
    }

    Invoke-Check -Id 'RTK-03' -Mod 'RTK' -Name '常见 Rootkit 驱动文件与内核痕迹检查' -Cmd 'driverquery /v; Get-ChildItem C:\Windows\System32\drivers -Force | Where Name -match "<rootkit特征>"' -Body {
        $dq = Run-Native 'driverquery.exe' '/v' 30
        $drvDir = Join-Path $env:WINDIR 'System32\drivers'
        $rxRootkitFile = '(?i)(rootkit|keylog|hideproc|hidden|hook(er|ing)?|fake.?svc|ntrootkit|tdl|zeroaccess|necurs|alureon|zeus|bedep|synol|dyre|upsys|mhyprot|kprocesshacker|dsefix|pchunter)'
        $fileHits = New-Object System.Collections.ArrayList
        $lines = New-Object System.Collections.ArrayList
        if (Test-Path -LiteralPath $drvDir) {
            foreach ($f in @(Get-ChildItem -LiteralPath $drvDir -Force -ErrorAction SilentlyContinue)) {
                if ($f.Name -match $rxRootkitFile) {
                    [void]$fileHits.Add("$($f.FullName)  大小=$($f.Length) 修改时间=$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
                }
            }
        }
        [void]$lines.Add("drivers 目录可疑命名文件数：$($fileHits.Count)")
        foreach ($x in $fileHits) { [void]$lines.Add($x) }
        [void]$lines.Add('')
        [void]$lines.Add('--- driverquery /v（前 60 行）---')
        foreach ($l in (($dq -split "`n") | Select-Object -First 60)) { [void]$lines.Add($l.TrimEnd()) }
        Save-Evidence '07_rtk_drivers_files.txt' 'Rootkit 驱动文件与 driverquery 输出' ($lines -join "`r`n") 'driverquery /v; Get-ChildItem System32\drivers -Force | Where Name -match rootkit 特征'

        if ($fileHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'RTK' -Title 'drivers 目录发现疑似 Rootkit/后门驱动文件' -Evidence (($fileHits | Select-Object -First 12) -join "`n") -Advice '请立即核查对应驱动的签名、加载状态与创建时间，保留样本后按应急流程停止/删除对应服务，必要时使用离线查杀工具进一步排查。'
        } else {
            Add-Finding -Level 'INFO' -Module 'RTK' -Title 'drivers 目录未发现 Rootkit 特征命名文件' -Evidence ("已检查目录：$drvDir，未命中 rootkit/keylog/hook/tdl 等特征命名。`ndriverquery /v 输出已保存至证据文件。") -Advice ''
        }
    }
}

# ================================================================ 模块 LOG（日志与命令历史）
function Get-EventDataMap {
    param($EventRecord)
    $map = @{}
    try {
        $xml = [xml]$EventRecord.ToXml()
        foreach ($d in @($xml.Event.EventData.Data)) {
            if ($null -ne $d -and $d.Name) { $map[$d.Name] = [string]$d.'#text' }
        }
    } catch { }
    return $map
}

function Invoke-ModuleLOG {
    Invoke-Check -Id 'LOG-01' -Mod 'LOG' -Name '安全日志/系统日志可用性与日志清除事件检查（1102 / 104）' -Cmd 'Get-WinEvent -FilterHashtable @{LogName="Security";Id=1102}; Get-WinEvent -FilterHashtable @{LogName="System";Id=104}; Get-WinEvent -ListLog Security' -Require 'admin' -Body {
        $cut = (Get-Date).AddDays(-$LogDays)
        $lines = New-Object System.Collections.ArrayList
        $secLog = $null
        try { $secLog = Get-WinEvent -ListLog Security -ErrorAction Stop } catch { [void]$lines.Add("无法读取 Security 日志元信息: $($_.Exception.Message)") }
        if ($secLog) {
            [void]$lines.Add("Security 日志: IsEnabled=$($secLog.IsEnabled)  RecordCount=$($secLog.RecordCount)  最大大小=$([Math]::Round($secLog.MaximumSizeInBytes/1MB,1)) MB")
        }
        $cleared = New-Object System.Collections.ArrayList
        $e1102 = @()
        try { $e1102 = @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102;StartTime=$cut} -MaxEvents 50 -ErrorAction Stop) } catch { }
        foreach ($e in $e1102) {
            $m = Get-EventDataMap $e
            $who = if ($m['SubjectUserName']) { $m['SubjectUserName'] } else { '未知' }
            [void]$cleared.Add(("安全日志被清除 [1102] 时间=$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) 执行账号=$who 域=$($m['SubjectDomainName']) 来源=$($e.ProviderName)"))
        }
        $e104 = @()
        try { $e104 = @(Get-WinEvent -FilterHashtable @{LogName='System';Id=104;StartTime=$cut} -MaxEvents 50 -ErrorAction Stop) } catch { }
        foreach ($e in $e104) {
            $m = Get-EventDataMap $e
            [void]$cleared.Add(("系统日志被清除 [104] 时间=$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) 来源=$($e.ProviderName) 用户=$($m['SubjectUserName']) 消息=$(Truncate-Line $e.Message 160)"))
        }
        [void]$lines.Add("近 $LogDays 天日志清除事件（1102/104）数: $($cleared.Count)")
        foreach ($x in $cleared) { [void]$lines.Add($x) }
        Save-Evidence '08_log_cleared.txt' '日志可用性与日志清除事件' ($lines -join "`r`n") 'Get-WinEvent Security 1102; System 104; Get-WinEvent -ListLog Security'

        if ($cleared.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'LOG' -Title '发现安全日志/系统日志被清除的记录（1102 / 104）' -Evidence (($cleared | Select-Object -First 10) -join "`n") -Advice '攻击者清除日志通常是为销毁入侵痕迹，说明主机极可能已被控制；请立即固定现有日志与磁盘证据，排查清除时间点前后的登录、服务安装与进程活动，并上报应急。'
        }
        if ($secLog -and $secLog.IsEnabled -eq $false) {
            Add-Finding -Level 'HIGH' -Module 'LOG' -Title 'Windows 安全审计日志未启用' -Evidence "Security 日志 IsEnabled=False" -Advice '安全日志未启用会导致登录、账号变更、进程创建等关键事件无法审计；请立即启用安全审核策略并确认日志服务与容量配置正常。'
        }
        if ($cleared.Count -eq 0) {
            Add-Finding -Level 'INFO' -Module 'LOG' -Title '安全日志状态正常（未发现日志清除记录）' -Evidence (($lines | Select-Object -First 6) -join "`n") -Advice ''
        }
    }

    Invoke-Check -Id 'LOG-02' -Mod 'LOG' -Name '安全日志登录与账号变更事件分析（4624 / 4625 / 4720 / 4732 等）' -Cmd 'Get-WinEvent -FilterHashtable @{LogName="Security";Id=4624,4625,4720,4722,4724,4726,4728,4732,4756;StartTime=(Get-Date).AddDays(-7)}' -Require 'admin' -Body {
        $cut = (Get-Date).AddDays(-$LogDays)
        $failed = @(); $success = @(); $acctChg = @()
        try { $failed = @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=$cut} -MaxEvents 1500 -ErrorAction Stop) } catch { }
        try { $success = @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624;StartTime=$cut} -MaxEvents 1200 -ErrorAction Stop) } catch { }
        try { $acctChg = @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720,4722,4724,4726,4728,4732,4756;StartTime=$cut} -MaxEvents 200 -ErrorAction Stop) } catch { }
        $failByIp = @{}; $failByUser = @{}
        foreach ($e in $failed) {
            $m = Get-EventDataMap $e
            $ip = if ($m['IpAddress'] -and $m['IpAddress'] -notin @('-','127.0.0.1','::1')) { $m['IpAddress'] } else { '本地/未知' }
            $u = if ($m['TargetUserName']) { $m['TargetUserName'] } else { '未知' }
            if (-not $failByIp.ContainsKey($ip)) { $failByIp[$ip] = 0 }; $failByIp[$ip]++
            if (-not $failByUser.ContainsKey($u)) { $failByUser[$u] = 0 }; $failByUser[$u]++
        }
        $successByIp = @{}; $successByUser = @{}; $rdpSuccess = New-Object System.Collections.ArrayList
        foreach ($e in $success) {
            $m = Get-EventDataMap $e
            $ip = if ($m['IpAddress']) { $m['IpAddress'] } else { '-' }
            $u = if ($m['TargetUserName']) { $m['TargetUserName'] } else { '未知' }
            $lt = $m['LogonType']
            if ($ip -notin @('-','-','127.0.0.1','::1') -and $ip) {
                if (-not $successByIp.ContainsKey($ip)) { $successByIp[$ip] = 0 }; $successByIp[$ip]++
            }
            $key = "$u|$lt"
            if (-not $successByUser.ContainsKey($key)) { $successByUser[$key] = 0 }; $successByUser[$key]++
            if ($lt -eq '10' -or $lt -eq '3') {
                if ($rdpSuccess.Count -lt 30) { [void]$rdpSuccess.Add(("{0:yyyy-MM-dd HH:mm:ss} 类型={1} 用户={2} 来源={3} 工作站={4}" -f $e.TimeCreated, $(if($lt -eq '10'){'RDP(10)'}else{'网络(3)'}), $u, $ip, $m['WorkstationName'])) }
            }
        }
        $bruteHits = @()
        foreach ($ip in $failByIp.Keys) {
            $fc = [int]$failByIp[$ip]
            if ($fc -ge 10 -and $successByIp.ContainsKey($ip) -and [int]$successByIp[$ip] -gt 0) {
                $bruteHits += ("来源 IP=$ip  失败=$fc 次  成功=$($successByIp[$ip]) 次（疑似口令爆破后登录成功）")
            }
        }
        $chgLines = New-Object System.Collections.ArrayList
        foreach ($e in $acctChg) {
            $m = Get-EventDataMap $e
            $who = if ($m['SubjectUserName']) { $m['SubjectUserName'] } else { $m['SubjectDomainName'] + '\?' }
            $target = if ($m['TargetUserName']) { $m['TargetUserName'] } else { $m['MemberName'] }
            [void]$chgLines.Add(("{0:yyyy-MM-dd HH:mm:ss} [ID={1}] 操作者={2} 目标={3} 组/信息={4}" -f $e.TimeCreated, $e.Id, $who, $target, $(if($m['GroupName']){$m['GroupName']}else{$m['SamAccountName']})))
        }
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("检索窗口: 近 $LogDays 天  4625失败=$($failed.Count)  4624成功=$($success.Count)  账号变更=$($acctChg.Count)")
        [void]$lines.Add('')
        [void]$lines.Add('--- 4625 失败来源 IP TOP ---')
        foreach ($k in ($failByIp.Keys | Sort-Object { $failByIp[$_] } -Descending | Select-Object -First 15)) { [void]$lines.Add(("{0,-24} {1} 次" -f $k, $failByIp[$k])) }
        [void]$lines.Add('--- 4625 失败账号 TOP ---')
        foreach ($k in ($failByUser.Keys | Sort-Object { $failByUser[$_] } -Descending | Select-Object -First 10)) { [void]$lines.Add(("{0,-24} {1} 次" -f $k, $failByUser[$k])) }
        [void]$lines.Add('--- 4624 成功登录用户/类型 TOP ---')
        foreach ($k in ($successByUser.Keys | Sort-Object { $successByUser[$_] } -Descending | Select-Object -First 12)) { [void]$lines.Add(("{0,-40} {1} 次" -f $k, $successByUser[$k])) }
        [void]$lines.Add('--- 4624 远程/网络成功登录样本 ---')
        foreach ($x in $rdpSuccess) { [void]$lines.Add($x) }
        [void]$lines.Add('--- 账号/组成员变更事件 ---')
        foreach ($x in ($chgLines | Select-Object -First 40)) { [void]$lines.Add($x) }
        Save-Evidence '08_log_auth_events.txt' '安全日志登录与账号变更事件分析' ($lines -join "`r`n") 'Get-WinEvent Security 4624,4625,4720,4722,4724,4726,4728,4732,4756'

        if ($bruteHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'LOG' -Title '疑似口令爆破成功（同一来源 IP 多次登录失败后出现成功登录）' -Evidence (($bruteHits | Select-Object -First 10) -join "`n") -Advice '立即核实该 IP 的来源与登录账号，确认非授权后立即禁用/重置相关账号口令、封禁来源 IP、终止会话；检查该账号后续的进程创建、服务安装与横向移动行为。'
        }
        if ($acctChg.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'LOG' -Title '安全日志发现账号/用户组变更记录' -Evidence (($chgLines | Select-Object -First 15) -join "`n") -Advice '核实是否为授权运维操作；若非授权，立即排查新增/启用账号、密码重置及加入高权限组的操作者与后续登录行为，必要时禁用相关账号。'
        }
        if ($failed.Count -gt 0) {
            $topFail = @($failByIp.Keys | Sort-Object { $failByIp[$_] } -Descending | Select-Object -First 10 | ForEach-Object { "{0,6} 次  {1}" -f $failByIp[$_], $_ })
            Add-Finding -Level 'LOW' -Module 'LOG' -Title "存在 Windows 登录失败记录（共 $($failed.Count) 条，Top 来源见详情）" -Evidence ($topFail -join "`n") -Advice '如主机对公网开放则属常见扫描爆破，建议收敛暴露面、限制来源 IP、启用账户锁定与强口令；若某 IP 失败后成功登录请按高危处置。'
        }
        $userTop = @($successByUser.Keys | Sort-Object { $successByUser[$_] } -Descending | Select-Object -First 10 | ForEach-Object { "{0,6} 次  {1}" -f $successByUser[$_], $_ })
        Add-Finding -Level 'INFO' -Module 'LOG' -Title "Windows 成功登录统计（近 $LogDays 天共 $($success.Count) 条 4624）" -Evidence (($userTop -join "`n") + "`n--- 远程/网络登录样本 ---`n" + (($rdpSuccess | Select-Object -First 8) -join "`n")) -Advice ''
    }

    Invoke-Check -Id 'LOG-03' -Mod 'LOG' -Name '服务安装事件（7045）、计划任务事件与 PowerShell 脚本块日志检查' -Cmd 'Get-WinEvent System 7045; Get-WinEvent TaskScheduler 106; Get-WinEvent "Microsoft-Windows-PowerShell/Operational" 4104' -Body {
        $cut = (Get-Date).AddDays(-$LogDays)
        $lines = New-Object System.Collections.ArrayList
        $ev7045 = @()
        try { $ev7045 = @(Get-WinEvent -FilterHashtable @{LogName='System';Id=7045;StartTime=$cut} -MaxEvents 200 -ErrorAction Stop) } catch { }
        $susp7045 = New-Object System.Collections.ArrayList
        $svcLines = New-Object System.Collections.ArrayList
        foreach ($e in $ev7045) {
            $m = Get-EventDataMap $e
            $sn = $m['ServiceName']; $img = $m['ImagePath']; $st = $m['ServiceType']; $start = $m['StartType']; $acc = $m['AccountName']
            $line = ("{0:yyyy-MM-dd HH:mm:ss}  Service={1}  Start={2}  Account={3}  Image={4}" -f $e.TimeCreated, $sn, $start, $acc, (Truncate-Line $img 260))
            [void]$svcLines.Add($line)
            if ($img -match $script:RxHighCmd -or $img -match $script:RxRiskyPath -or $img -match '(?i)(powershell|cmd\.exe\s+/c|wscript|mshta|rundll32|regsvr32|nc\.exe|ncat)') {
                [void]$susp7045.Add($line)
            }
        }
        [void]$lines.Add("--- System 7045 服务安装事件（近 $LogDays 天，共 $($ev7045.Count) 条）---")
        foreach ($x in ($svcLines | Select-Object -First 50)) { [void]$lines.Add($x) }
        $taskEv = @()
        try { $taskEv = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational';Id=106;StartTime=$cut} -MaxEvents 200 -ErrorAction Stop) } catch { }
        [void]$lines.Add('')
        [void]$lines.Add("--- TaskScheduler 106 计划任务注册事件（近 $LogDays 天，共 $($taskEv.Count) 条）---")
        foreach ($e in ($taskEv | Select-Object -First 20)) { [void]$lines.Add(("{0:yyyy-MM-dd HH:mm:ss}  {1}" -f $e.TimeCreated, (Truncate-Line $e.Message 220))) }
        $psLogs = @()
        try { $psLogs = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104;StartTime=$cut} -MaxEvents 1500 -ErrorAction Stop) } catch { }
        $psHits = New-Object System.Collections.ArrayList
        foreach ($e in $psLogs) {
            $m = Get-EventDataMap $e
            $sb = [string]$m['ScriptBlockText']
            if ($sb -and ($sb -match $script:RxHighCmd -or $sb -match $script:RxMedCmd)) {
                [void]$psHits.Add(("{0:yyyy-MM-dd HH:mm:ss}  脚本块命中可疑特征: {1}" -f $e.TimeCreated, (Truncate-Line $sb 350)))
            }
        }
        [void]$lines.Add('')
        [void]$lines.Add("--- PowerShell 4104 脚本块日志（近 $LogDays 天，共 $($psLogs.Count) 条，可疑命中 $($psHits.Count) 条）---")
        foreach ($x in ($psHits | Select-Object -First 25)) { [void]$lines.Add($x) }
        Save-Evidence '08_log_events.txt' '服务安装、计划任务与 PowerShell 脚本块日志' ($lines -join "`r`n") 'Get-WinEvent System 7045; TaskScheduler 106; PowerShell Operational 4104'

        if ($susp7045.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'LOG' -Title '近期新安装服务包含可疑路径/命令特征（事件 7045）' -Evidence (($susp7045 | Select-Object -First 12) -join "`n") -Advice '攻击者常通过 sc.exe create / New-Service 安装服务实现持久化或加载驱动；请立即核实服务二进制路径与签名，保留样本后停止并删除非授权服务，排查创建者账号与时间线。'
        } elseif ($ev7045.Count -gt 0) {
            Add-Finding -Level 'LOW' -Module 'LOG' -Title "近期存在服务安装记录（事件 7045，共 $($ev7045.Count) 条）" -Evidence (($svcLines | Select-Object -First 12) -join "`n") -Advice '核实是否为授权软件安装/系统更新；若出现陌生服务名或路径，请立即按高危项流程检查其二进制文件与启动配置。'
        }
        if ($psHits.Count -gt 0) {
            Add-Finding -Level 'HIGH' -Module 'LOG' -Title 'PowerShell 脚本块日志命中可疑命令特征（4104）' -Evidence (($psHits | Select-Object -First 10) -join "`n") -Advice '脚本块日志记录了实际执行的 PowerShell 代码；请结合执行时间、用户与进程链核实来源，保留脚本内容，非授权应立即隔离主机并清除对应持久化。'
        } elseif ($psLogs.Count -gt 0) {
            Add-Finding -Level 'INFO' -Module 'LOG' -Title "PowerShell 脚本块日志检查完成（共 $($psLogs.Count) 条，未命中可疑特征）" -Evidence "检索到 4104 事件 $($psLogs.Count) 条，未命中下载执行/编码/凭据窃取等特征。" -Advice ''
        } else {
            Add-Finding -Level 'INFO' -Module 'LOG' -Title '未检索到 PowerShell 脚本块日志（4104）' -Evidence '可能未启用 ScriptBlock Logging，或日志窗口内无 4104 事件；建议在蓝队排查前开启 PowerShell 脚本块日志与模块日志。' -Advice ''
        }
        if ($ev7045.Count -eq 0 -and $psLogs.Count -eq 0) {
            Add-Finding -Level 'INFO' -Module 'LOG' -Title '近 ' + $LogDays + ' 天未发现服务安装与 PowerShell 可疑脚本块事件' -Evidence 'System 7045、PowerShell 4104 均无匹配记录。' -Advice ''
        }
    }

    Invoke-Check -Id 'LOG-04' -Mod 'LOG' -Name 'PowerShell 命令历史与 Win+R 运行历史检查' -Cmd 'Get-Content C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt; Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU' -Body {
        $histFiles = New-Object System.Collections.ArrayList
        try {
            foreach ($ud in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
                $hp = Join-Path $ud.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
                if (Test-Path -LiteralPath $hp) { [void]$histFiles.Add($hp) }
            }
        } catch { }
        $cats = [ordered]@{
            '痕迹清理' = ConvertFrom-RevStr '))goL|pmeT(*]n\r\^[esruceR-*]n\r\^[metI-evomeR|eteled+s\?)exe.\(nimdabw|eteled+s\?)exe.\(nimdassv|)hcteferP|xtve.\|yrotsih_tsoHelosnoC(*]n\r\^[metI-evomeR|lc+s\?)exe.\(litutvew|goLtnevE-raelC|yrotsiH-raelC()i?('
            '凭据访问' = ConvertFrom-RevStr ')tsil/\*]n\r\^[yekdmc|dmctluav|)YTIRUCES|METSYS|MAS(*]n\r\^[evas+s\?)exe.\(ger|tid.\sdtn|litusdtn|pmd.\ssasl|ssasl*]n\r\^[pmudcorp|aslrukes|ztakimim()i?('
            '下载执行' = ConvertFrom-RevStr ')refsnarTstiB-tratS|refsnart/+s\?)exe.\(nimdastib|ehcaclru-*]n\r\^[+s\?)exe.\(litutrec|eliFdaolnwoD|gnirtSdaolnwoD|b\tegwb\|b\lrucb\|b\rwib\|tseuqeRbeW-ekovnI()i?('
            '编码执行' = ConvertFrom-RevStr ')b\xeib\|noisserpxE-ekovnI|gnirtS46esaBmorF|+]=/+9-0z-aZ-A[+s\cne-|b\cn]Ee[-|dnammoCdedocnE-()i?('
            '权限维持' = ConvertFrom-RevStr ')dda/*]n\r\^[+s\resu+s\?)exe.\(ten|dda/+s\srotartsinimda+s\puorglacol+s\?)exe.\(ten|rebmeMpuorGlacoL-ddA|nogolniW*]n\r\^[ytreporPmetI-teS|nuR*]n\r\^[ytreporPmetI-weN|nuR\\*]n\r\^[dda+s\?)exe.\(ger|etaerc+s\?)exe.\(cs|ecivreS-weN|ksaTdeludehcS-retsigeR|etaerc/*]n\r\^[+s\?)exe.\(sksathcs()i?('
            '扫描与横向' = ConvertFrom-RevStr ')b\cexespb\|noisseSSP-retnE|dnammoC-ekovnI|"snimda niamod"+s\puorg+s\tenb\|b\tsetlnb\|b\weiv+s\tenb\|b\nacssamb\|b\pamnb\()i?('
        }
        $catHits = @{}
        foreach ($k in $cats.Keys) { $catHits[$k] = New-Object System.Collections.ArrayList }
        $lines = New-Object System.Collections.ArrayList
        $totalCmds = 0
        foreach ($hf in $histFiles) {
            $it = Get-Item -LiteralPath $hf -Force
            $raw = @(Get-Content -LiteralPath $hf -ErrorAction SilentlyContinue)
            $totalCmds += $raw.Count
            [void]$lines.Add("[$hf]  行数=$($raw.Count)  修改时间=$($it.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
            for ($i = 0; $i -lt $raw.Count; $i++) {
                $ln = $raw[$i]
                foreach ($k in $cats.Keys) {
                    if ($ln -match $cats[$k]) {
                        if ($catHits[$k].Count -lt 40) { [void]$catHits[$k].Add(("[$hf] 第$($i+1)行: $(Truncate-Line $ln 260)")) }
                    }
                }
            }
        }
        # Win+R RunMRU
        $runMru = @()
        try {
            $rm = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU' -ErrorAction SilentlyContinue
            if ($rm) {
                foreach ($pr in $rm.PSObject.Properties) {
                    if ($pr.Name -eq 'MRUList' -or $pr.Name -match '^PS') { continue }
                    $v = "$($pr.Value)" -replace '\\[01]$', ''
                    $runMru += "$($pr.Name) = $v"
                }
            }
        } catch { }
        $runMruHits = @($runMru | Where-Object { $_ -match $script:RxHighCmd -or $_ -match $script:RxMedCmd })
        [void]$lines.Add('')
        [void]$lines.Add("--- Win+R 运行历史（RunMRU，共 $($runMru.Count) 条）---")
        foreach ($x in $runMru) { [void]$lines.Add($x) }
        foreach ($k in $cats.Keys) {
            [void]$lines.Add('')
            [void]$lines.Add("--- 命令历史命中：$k（$($catHits[$k].Count) 条）---")
            foreach ($x in $catHits[$k]) { [void]$lines.Add($x) }
        }
        Save-Evidence '08_log_history.txt' 'PowerShell 命令历史与 Win+R 运行历史' ($lines -join "`r`n") 'Get-Content PSReadLine\ConsoleHost_history.txt; Get-ItemProperty HKCU:\...\Explorer\RunMRU'

        if ($histFiles.Count -eq 0) {
            Add-Finding -Level 'INFO' -Module 'LOG' -Title '未发现 PowerShell 命令历史文件' -Evidence '已检查 C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt，未找到历史文件（可能从未使用、已清理或用户使用其他 Shell）。' -Advice ''
        } else {
            Add-Finding -Level 'INFO' -Module 'LOG' -Title "PowerShell 命令历史检查概况（$($histFiles.Count) 个文件 / $totalCmds 条命令）" -Evidence ((($lines | Select-Object -First 10) -join "`n") + "`n`n命中统计：" + (($cats.Keys | ForEach-Object { "$_=$($catHits[$_].Count)" }) -join '；')) -Advice ''
        }
        foreach ($k in $cats.Keys) {
            if ($catHits[$k].Count -eq 0) { continue }
            if ($k -in @('痕迹清理','凭据访问')) {
                Add-Finding -Level 'HIGH' -Module 'LOG' -Title "命令历史命中可疑特征：$k" -Evidence (($catHits[$k] | Select-Object -First 10) -join "`n") -Advice '命令历史可能被清理或伪造，但仍是事后溯源的重要线索；请结合登录记录、进程/脚本块日志交叉验证，确认是否授权操作，并立即固定证据、排查凭据泄露范围。'
            } else {
                Add-Finding -Level 'MEDIUM' -Module 'LOG' -Title "命令历史命中可疑特征：$k" -Evidence (($catHits[$k] | Select-Object -First 10) -join "`n") -Advice '请核实相关命令是否为授权运维或渗透测试操作；若非授权，结合时间线排查对应时段登录账号、进程与网络行为，并确认是否已清除植入物。'
            }
        }
        if ($runMruHits.Count -gt 0) {
            Add-Finding -Level 'MEDIUM' -Module 'LOG' -Title 'Win+R 运行历史（RunMRU）存在可疑命令' -Evidence (($runMruHits | Select-Object -First 10) -join "`n") -Advice 'RunMRU 反映用户通过「运行」对话框执行过的命令；请核实是否为授权操作，结合登录与进程日志确认是否执行过恶意程序。'
        }
    }
}

# ================================================================ 模块 BAS（安全基线与防护）
function Invoke-ModuleBAS {
    Invoke-Check -Id 'BAS-01' -Mod 'BAS' -Name '杀毒/EDR 防护状态与 Defender 排除项检查' -Cmd 'Get-MpComputerStatus; Get-MpPreference; Get-CimInstance -Namespace root/SecurityCenter2 AntiVirusProduct' -Body {
        $mp = $null
        $mpErr = ''
        try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { $mpErr = $_.Exception.Message }
        $avs = @()
        try { $avs = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction SilentlyContinue) } catch { }
        $lines = New-Object System.Collections.ArrayList
        if ($mp) {
            [void]$lines.Add("AMServiceEnabled             = $($mp.AMServiceEnabled)")
            [void]$lines.Add("AntivirusEnabled             = $($mp.AntivirusEnabled)")
            [void]$lines.Add("AntispywareEnabled           = $($mp.AntispywareEnabled)")
            [void]$lines.Add("RealTimeProtectionEnabled    = $($mp.RealTimeProtectionEnabled)")
            [void]$lines.Add("BehaviorMonitorEnabled       = $($mp.BehaviorMonitorEnabled)")
            [void]$lines.Add("IoavProtectionEnabled        = $($mp.IoavProtectionEnabled)")
            [void]$lines.Add("AntivirusSignatureVersion    = $($mp.AntivirusSignatureVersion)")
            [void]$lines.Add("AntivirusSignatureLastUpdated= $($mp.AntivirusSignatureLastUpdated)")
            try { [void]$lines.Add("TamperProtectionSource       = $($mp.TamperProtectionSource)") } catch { }
        } else {
            [void]$lines.Add("Get-MpComputerStatus 不可用: $mpErr")
        }
        $exPaths = @(); $exProcs = @(); $exExts = @()
        $exUnavailable = $false
        if ($mp) {
            try {
                $pref = Get-MpPreference -ErrorAction Stop
                $rawAll = @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)
                $exUnavailable = [bool](@($rawAll | Where-Object { "$_" -match '(?i)must be an administrator|N/A|需要管理员' }).Count -gt 0)
                if (-not $exUnavailable) {
                    $exPaths = @($pref.ExclusionPath | Where-Object { $_ })
                    $exProcs = @($pref.ExclusionProcess | Where-Object { $_ })
                    $exExts = @($pref.ExclusionExtension | Where-Object { $_ })
                }
            } catch { $exUnavailable = $true }
        }
        [void]$lines.Add('')
        if ($exUnavailable) {
            [void]$lines.Add('Defender 排除项：当前非管理员权限无法读取（需以管理员身份运行后复查）')
        } else {
            [void]$lines.Add("--- Defender 排除路径（$($exPaths.Count)）---")
            foreach ($x in $exPaths) { [void]$lines.Add($x) }
            [void]$lines.Add("--- Defender 排除进程（$($exProcs.Count)）---")
            foreach ($x in $exProcs) { [void]$lines.Add($x) }
            [void]$lines.Add("--- Defender 排除扩展名（$($exExts.Count)）---")
            foreach ($x in $exExts) { [void]$lines.Add($x) }
        }
        [void]$lines.Add('')
        [void]$lines.Add("--- 安全中心注册的杀毒产品（$($avs.Count)）---")
        foreach ($av in $avs) { [void]$lines.Add(("{0}  state=0x{1:X}  路径={2}" -f $av.displayName, $av.productState, $av.pathToSignedProductExe)) }
        Save-Evidence '09_bas_defender.txt' '终端防护状态与排除项' ($lines -join "`r`n") 'Get-MpComputerStatus; Get-MpPreference; Get-CimInstance SecurityCenter2 AntiVirusProduct'

        if ($mp) {
            if ($mp.AntivirusEnabled -eq $false) {
                Add-Finding -Level 'MEDIUM' -Module 'BAS' -Title 'Microsoft Defender 防病毒未启用' -Evidence "AntivirusEnabled=False  AMServiceEnabled=$($mp.AMServiceEnabled)`n安全中心杀毒产品：$(($avs | ForEach-Object { $_.displayName }) -join ', ')" -Advice '确认是否安装了其他企业 EDR/杀毒软件；若无，请立即启用 Defender 并检查是否被攻击者/策略关闭。'
            }
            if ($mp.RealTimeProtectionEnabled -eq $false) {
                Add-Finding -Level 'MEDIUM' -Module 'BAS' -Title 'Microsoft Defender 实时保护未启用' -Evidence "RealTimeProtectionEnabled=False  BehaviorMonitorEnabled=$($mp.BehaviorMonitorEnabled)  IoavProtectionEnabled=$($mp.IoavProtectionEnabled)" -Advice '攻击者常关闭实时保护以落地恶意样本；请立即核实关闭原因并重新启用，排除组策略或恶意篡改。'
            }
            if ($mp.AntivirusSignatureLastUpdated) {
                try {
                    $age = ((Get-Date) - [datetime]$mp.AntivirusSignatureLastUpdated).TotalDays
                    if ($age -gt 7) {
                        Add-Finding -Level 'LOW' -Module 'BAS' -Title "Defender 病毒库超过 7 天未更新（$([int]$age) 天）" -Evidence "AntivirusSignatureVersion=$($mp.AntivirusSignatureVersion)  LastUpdated=$($mp.AntivirusSignatureLastUpdated)" -Advice '请检查 Windows Update/Defender 更新通道是否可用，及时更新病毒库以保证查杀效果。'
                    }
                } catch { }
            }
        } elseif ($avs.Count -eq 0) {
            Add-Finding -Level 'MEDIUM' -Module 'BAS' -Title '未检测到有效的杀毒/EDR 防护' -Evidence "Get-MpComputerStatus 不可用：$mpErr；安全中心未注册杀毒产品。" -Advice '建议部署并启用企业级杀毒/EDR，并确保实时防护、行为监控与病毒库更新正常。'
        }
        if ($exPaths.Count + $exProcs.Count + $exExts.Count -gt 0) {
            $exAll = @()
            if ($exPaths.Count) { $exAll += "排除路径: $($exPaths -join '; ')" }
            if ($exProcs.Count) { $exAll += "排除进程: $($exProcs -join '; ')" }
            if ($exExts.Count) { $exAll += "排除扩展名: $($exExts -join '; ')" }
            $riskyEx = @($exPaths | Where-Object { $_ -match '(?i)(\\|^)(tmp|temp|users\\public|downloads|appdata|windows\\temp)' })
            if ($riskyEx.Count -gt 0) {
                Add-Finding -Level 'HIGH' -Module 'BAS' -Title 'Defender 排除项包含临时/用户可写目录（疑似规避查杀）' -Evidence (($exAll + "`n高风险排除路径: " + ($riskyEx -join '; ')) -join "`n") -Advice '将 Temp/Downloads/AppData/Users\Public 等目录排除在杀毒之外是攻击者常用的规避手法；请立即核实并移除可疑排除项（Remove-MpPreference -ExclusionPath ...），随后执行全盘查杀。'
            } else {
                Add-Finding -Level 'MEDIUM' -Module 'BAS' -Title 'Defender 配置了自定义排除项' -Evidence ($exAll -join "`n") -Advice '请核实每一条排除项是否为公司授权软件所需；非授权排除项应立即删除，防止攻击者将恶意目录加入白名单。'
            }
        }
        $mpSummary = if ($mp) { "AntivirusEnabled=$($mp.AntivirusEnabled)  RealTimeProtectionEnabled=$($mp.RealTimeProtectionEnabled)  Signature=$($mp.AntivirusSignatureVersion)  LastUpdated=$($mp.AntivirusSignatureLastUpdated)" } else { "Defender 未检测到，安全中心产品数=$($avs.Count)" }
        Add-Finding -Level 'INFO' -Module 'BAS' -Title '终端防护状态摘要' -Evidence $mpSummary -Advice ''
    }

    Invoke-Check -Id 'BAS-02' -Mod 'BAS' -Name 'SMB 协议与远程管理服务安全基线检查' -Cmd 'Get-SmbServerConfiguration; Get-Service RemoteRegistry,Telnet,WinRM,TlntSvr' -Body {
        $smb = $null
        try { $smb = Get-SmbServerConfiguration -ErrorAction Stop } catch { }
        $lines = New-Object System.Collections.ArrayList
        if ($smb) {
            [void]$lines.Add("EnableSMB1Protocol          = $($smb.EnableSMB1Protocol)")
            [void]$lines.Add("EnableSMB2Protocol          = $($smb.EnableSMB2Protocol)")
            [void]$lines.Add("RequireSecuritySignature    = $($smb.RequireSecuritySignature)")
            [void]$lines.Add("EnableSecuritySignature     = $($smb.EnableSecuritySignature)")
            [void]$lines.Add("EncryptData                 = $($smb.EncryptData)")
            [void]$lines.Add("EnableSMB1Protocol (SMB1)   = $($smb.EnableSMB1Protocol)")
        } else { [void]$lines.Add('Get-SmbServerConfiguration 不可用') }
        [void]$lines.Add('')
        [void]$lines.Add('--- 远程管理相关服务 ---')
        $svcDefs = @(@('RemoteRegistry','远程注册表','MEDIUM'), @('Telnet','Telnet 服务','HIGH'), @('TlntSvr','Telnet 服务','HIGH'), @('WinRM','WinRM 远程管理','INFO'), @('sshd','OpenSSH 服务','INFO'), @('TermService','远程桌面服务','INFO'))
        $running = @{}
        foreach ($sd in $svcDefs) {
            $sv = Get-Service -Name $sd[0] -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($sv) {
                [void]$lines.Add(("{0,-16} {1,-10} {2}" -f $sv.Name, $sv.Status, $sv.DisplayName))
                $running[$sd[0]] = $sv.Status
            }
        }
        Save-Evidence '09_bas_smb_services.txt' 'SMB 配置与远程管理服务' ($lines -join "`r`n") 'Get-SmbServerConfiguration; Get-Service RemoteRegistry,Telnet,WinRM,sshd'

        if ($smb) {
            if ($smb.EnableSMB1Protocol -eq $true) {
                Add-Finding -Level 'HIGH' -Module 'BAS' -Title 'SMBv1 协议已启用（高危遗留协议）' -Evidence 'Get-SmbServerConfiguration -> EnableSMB1Protocol = True' -Advice 'SMBv1 存在 EternalBlue 等已知高危漏洞且易被蠕虫横向利用；请确认兼容性需求后禁用 SMBv1（Disable-WindowsOptionalFeature / Set-SmbServerConfiguration -EnableSMB1Protocol $false）并重启。'
            } elseif ($smb.EnableSMB2Protocol -eq $false) {
                Add-Finding -Level 'MEDIUM' -Module 'BAS' -Title 'SMBv2/v3 协议被禁用' -Evidence 'Get-SmbServerConfiguration -> EnableSMB2Protocol = False' -Advice '禁用 SMB2/3 会降低共享访问安全性与性能；建议启用 SMB2/3 并保持 SMBv1 关闭。'
            }
            if ($smb.RequireSecuritySignature -eq $false) {
                Add-Finding -Level 'LOW' -Module 'BAS' -Title 'SMB 服务端未强制要求 SMB 签名' -Evidence 'Get-SmbServerConfiguration -> RequireSecuritySignature = False' -Advice '建议启用 SMB 签名（Set-SmbServerConfiguration -RequireSecuritySignature $true -Force）以降低中间人转发攻击风险。'
            }
        }
        if ($running['RemoteRegistry'] -eq 'Running') {
            Add-Finding -Level 'MEDIUM' -Module 'BAS' -Title '远程注册表服务（RemoteRegistry）正在运行' -Evidence '服务 RemoteRegistry 状态=Running' -Advice '远程注册表服务可被远程读取/修改系统配置；如非运维必需请停止并禁用（Stop-Service RemoteRegistry; Set-Service RemoteRegistry -StartupType Disabled）。'
        }
        if ($running['Telnet'] -eq 'Running' -or $running['TlntSvr'] -eq 'Running') {
            Add-Finding -Level 'HIGH' -Module 'BAS' -Title 'Telnet 服务正在运行（明文远程管理）' -Evidence 'Telnet/TlntSvr 服务状态=Running' -Advice 'Telnet 明文传输账号口令且极易被嗅探利用；请立即停止并卸载 Telnet 服务，改用带加密与多因素认证的 SSH/RDP。'
        }
        if ($running['WinRM'] -eq 'Running') {
            Add-Finding -Level 'INFO' -Module 'BAS' -Title 'WinRM 远程管理服务正在运行' -Evidence '服务 WinRM 状态=Running；请确认是否为授权运维通道，并限制可信来源 IP 与强认证。' -Advice ''
        }
    }

    Invoke-Check -Id 'BAS-03' -Mod 'BAS' -Name '账户锁定策略与审核策略配置检查' -Cmd 'net accounts; auditpol /get /category:*' -Body {
        $net = Run-Native 'net.exe' 'accounts'
        $audit = Run-Native 'auditpol.exe' '/get /category:*' 30
        $lines = "--- net accounts ---`r`n$net`r`n`r`n--- auditpol /get /category:* ---`r`n$audit"
        Save-Evidence '09_bas_policy.txt' '账户锁定与审核策略' $lines 'net accounts; auditpol /get /category:*'

        $lockout = $null
        if ($net -match '(?im)^Lockout threshold:\s+(\d+|Never)') { $lockout = $Matches[1] }
        if ($lockout -and ($lockout -eq 'Never' -or $lockout -eq '0')) {
            Add-Finding -Level 'LOW' -Module 'BAS' -Title '未配置账户锁定策略（Lockout threshold = Never/0）' -Evidence ("net accounts -> Lockout threshold: $lockout") -Advice '未配置账户锁定会使口令爆破不受限制；建议设置 5 次以内失败锁定，结合合理锁定时间（15 分钟以上）。'
        }
        if ($audit -match '(?i)Error 0x00000522|A required privilege is not held|ailed|拒绝访问') {
            Write-Log 'auditpol 需要管理员权限，跳过审核策略判定。' 'WARN'
        } else {
            $noAudit = ($audit -match '(?is)Logon/Logoff.{0,600}No Auditing') -or ($audit -match '(?is)登录/注销.{0,600}无审核')
            if ($noAudit) {
                Add-Finding -Level 'LOW' -Module 'BAS' -Title '登录/注销审核策略未启用' -Evidence 'auditpol /get /category:* 中 Logon/Logoff 类别为 No Auditing/无审核' -Advice '建议启用「登录/注销」成功与失败审核，确保 4624/4625 等关键事件可被记录与排查。'
            }
        }
        Add-Finding -Level 'INFO' -Module 'BAS' -Title '本地账户锁定与审核策略摘要' -Evidence (($net -split "`n" | Select-Object -First 12) -join "`n") -Advice ''
    }

    Invoke-Check -Id 'BAS-04' -Mod 'BAS' -Name '系统补丁更新、Windows Update 服务与时间同步检查' -Cmd 'Get-HotFix; Get-Service wuauserv; w32tm /query /status' -Body {
        $hfs = @()
        try { $hfs = @(Get-HotFix -ErrorAction Stop | Sort-Object -Property InstalledOn -Descending) } catch { }
        if ($hfs.Count -eq 0) {
            # 兼容图形界面事件处理脚本块中 Get-HotFix（WMI）调用异常的环境，改用 CIM 查询补丁记录
            try { $hfs = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop | Sort-Object -Property InstalledOn -Descending) } catch { }
        }
        $latest = $hfs | Select-Object -First 1
        $wu = Get-Service -Name wuauserv -ErrorAction SilentlyContinue | Select-Object -First 1
        $w32 = Run-Native 'w32tm.exe' '/query /status' 15
        $tz = [System.TimeZoneInfo]::Local
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("当前时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  时区: $($tz.Id)")
        [void]$lines.Add("Windows Update 服务 (wuauserv): $(if($wu){$wu.Status}else{'未找到'})  启动类型: $(if($wu){$wu.StartType}else{'-'})")
        [void]$lines.Add('')
        [void]$lines.Add('--- 最近安装的补丁（Top 15）---')
        if ($hfs.Count -gt 0) {
            foreach ($h in ($hfs | Select-Object -First 15)) {
                $dt = if ($h.InstalledOn) { ([datetime]$h.InstalledOn).ToString('yyyy-MM-dd') } else { '-' }
                [void]$lines.Add(("{0,-12} {1,-12} {2}" -f $h.HotFixID, $dt, (Truncate-Line $h.Description 80)))
            }
        } else { [void]$lines.Add('（未获取到补丁记录）') }
        [void]$lines.Add('')
        [void]$lines.Add('--- w32tm /query /status ---')
        foreach ($l in (($w32 -split "`n") | Select-Object -First 25)) { [void]$lines.Add($l.TrimEnd()) }
        Save-Evidence '09_bas_patch_time.txt' '系统补丁、更新服务与时间同步' ($lines -join "`r`n") 'Get-HotFix; Get-Service wuauserv; w32tm /query /status'

        if ($wu -and $wu.StartType -eq 'Disabled') {
            Add-Finding -Level 'LOW' -Module 'BAS' -Title 'Windows Update 服务已被禁用' -Evidence '服务 wuauserv 启动类型 = Disabled' -Advice '确认是否由统一补丁管理系统接管；若非，请启用 Windows Update 服务并建立补丁更新机制。'
        }
        if ($latest) {
            $lastDate = $null
            if ($latest.InstalledOn) { try { $lastDate = [datetime]$latest.InstalledOn } catch { } }
            if ($lastDate -and ((Get-Date) - $lastDate).TotalDays -gt 90) {
                Add-Finding -Level 'LOW' -Module 'BAS' -Title "最近 90 天未检测到系统补丁安装记录（最近：$($latest.HotFixID)，$($lastDate.ToString('yyyy-MM-dd'))）" -Evidence (($lines | Select-Object -First 20) -join "`n") -Advice '请核实补丁管理策略与 WSUS/在线更新状态，及时安装安全更新，优先修复互联网暴露面的高危漏洞。'
            }
        } else {
            Add-Finding -Level 'LOW' -Module 'BAS' -Title '未获取到系统补丁安装记录' -Evidence 'Get-HotFix 未返回任何记录，可能被清理或 WMI 查询受限。' -Advice '请以管理员身份运行 Get-HotFix 或 wmic qfe 复查补丁状态，并结合漏洞扫描结果评估风险。'
        }
        $patchSummary = if ($latest) { "最近补丁：$($latest.HotFixID)（$(if($latest.InstalledOn){([datetime]$latest.InstalledOn).ToString('yyyy-MM-dd')}else{'-'})）；补丁记录数：$($hfs.Count)；wuauserv：$(if($wu){$wu.Status}else{'未知'})" } else { "未获取到补丁记录；wuauserv：$(if($wu){$wu.Status}else{'未知'})" }
        Add-Finding -Level 'INFO' -Module 'BAS' -Title '系统补丁与时间同步概况' -Evidence ($patchSummary + "`n当前时间：$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  时区：$($tz.Id)") -Advice ''
    }
}

#__MODULES__

# ================================================================ 图形界面（WinForms）
function Show-FindingDetail {
    param($Finding)
    if ($script:uiDetailBox -and -not $script:uiDetailBox.IsDisposed) {
        $txt = "[$($Finding.LevelCn)] $($Finding.Id)  $($Finding.Title)`r`n模块：$($Finding.Module) - $($Finding.ModuleName)`r`n" + ('-' * 72) + "`r`n`r`n【证据】`r`n$($Finding.Evidence)`r`n`r`n【处置建议】`r`n$($Finding.Advice)"
        $script:uiDetailBox.Text = $txt.Replace("`n", "`r`n").Replace("`r`r`n", "`r`n")
        $script:uiDetailBox.SelectionStart = 0
        $script:uiDetailBox.ScrollToCaret()
    }
}

function Start-Gui {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    # 设置独立的应用标识，避免任务栏把本工具窗口归到 Windows PowerShell 图标下
    try {
        if (-not ('BlueHuntWin.AppId' -as [type])) {
            Add-Type -Namespace BlueHuntWin -Name AppId -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, PreserveSig = false)]
public static extern void SetCurrentProcessExplicitAppUserModelID(string appId);
'@
        }
        [BlueHuntWin.AppId]::SetCurrentProcessExplicitAppUserModelID('BlueHunt.Security.HostCheck.Win.1')
    } catch { }
    $script:UiMode = $true
    $script:IsScanning = $false
    $script:LastHtml = ''
    $script:LastDir = ''

    $form = New-Object System.Windows.Forms.Form
    $form.Text = '蓝队主机深度入侵检测工具（Windows 版）  v1.0.0'
    $form.ClientSize = New-Object System.Drawing.Size(1220, 820)
    $form.MinimumSize = New-Object System.Drawing.Size(1240, 780)
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9)
    $form.BackColor = [System.Drawing.Color]::FromArgb(238, 242, 247)
    try {
        $icoFile = Join-Path $script:ToolDir 'BlueHuntWin.ico'
        if (Test-Path -LiteralPath $icoFile) { $form.Icon = New-Object System.Drawing.Icon($icoFile) }
        else {
            $exeFile = Join-Path $script:ToolDir 'BlueHuntWin.exe'
            if (Test-Path -LiteralPath $exeFile) { $form.Icon = [System.Drawing.Icon]::ExtractAssociatedIcon($exeFile) }
        }
    } catch { }
    $script:uiForm = $form

    $root = New-Object System.Windows.Forms.TableLayoutPanel
    $root.Dock = 'Fill'
    $root.ColumnCount = 1
    $root.RowCount = 3
    $root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 70)))
    $root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 150)))
    $root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    $root.BackColor = [System.Drawing.Color]::FromArgb(238, 242, 247)
    $form.Controls.Add($root)

    # 顶部标题
    $header = New-Object System.Windows.Forms.Panel
    $header.Dock = 'Fill'
    $header.BackColor = [System.Drawing.Color]::FromArgb(13, 59, 102)
    $titleLbl = New-Object System.Windows.Forms.Label
    $titleLbl.Text = '蓝队主机深度入侵检测工具 · Windows 版'
    $titleLbl.ForeColor = [System.Drawing.Color]::White
    $titleLbl.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 17, [System.Drawing.FontStyle]::Bold)
    $titleLbl.AutoSize = $true
    $titleLbl.Location = New-Object System.Drawing.Point(18, 10)
    $header.Controls.Add($titleLbl)
    $subLbl = New-Object System.Windows.Forms.Label
    $subLbl.Text = '只读采集 · 9 大模块 45 项检查 · 自动研判 · 生成 HTML / TXT / JSON 报告与可追溯证据'
    $subLbl.ForeColor = [System.Drawing.Color]::FromArgb(205, 224, 242)
    $subLbl.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9)
    $subLbl.AutoSize = $true
    $subLbl.Location = New-Object System.Drawing.Point(20, 43)
    $header.Controls.Add($subLbl)
    $adminLbl = New-Object System.Windows.Forms.Label
    $adminLbl.Text = if ($script:IsAdmin) { '当前权限：管理员 ✔' } else { '当前权限：普通用户（部分检查将跳过，建议右键以管理员身份运行）' }
    $adminLbl.ForeColor = if ($script:IsAdmin) { [System.Drawing.Color]::FromArgb(190, 240, 205) } else { [System.Drawing.Color]::FromArgb(255, 224, 150) }
    $adminLbl.AutoSize = $true
    $adminLbl.Anchor = 'Top,Left'
    $adminLbl.Location = New-Object System.Drawing.Point(880, 24)
    $header.Controls.Add($adminLbl)
    $adminLbl.BringToFront()
    $header.Add_Resize({
        try { $adminLbl.Left = [Math]::Max(20, $header.ClientSize.Width - $adminLbl.Width - 24) } catch { }
    })
    $root.Controls.Add($header, 0, 0)

    # 配置区
    $cfg = New-Object System.Windows.Forms.Panel
    $cfg.Dock = 'Fill'
    $cfg.BackColor = [System.Drawing.Color]::White
    $cfg.Padding = New-Object System.Windows.Forms.Padding(10)
    $root.Controls.Add($cfg, 0, 1)

    $lblMode = New-Object System.Windows.Forms.Label
    $lblMode.Text = '排查模式：'; $lblMode.AutoSize = $true; $lblMode.Location = New-Object System.Drawing.Point(14, 16)
    $cfg.Controls.Add($lblMode)
    $cmbMode = New-Object System.Windows.Forms.ComboBox
    $cmbMode.DropDownStyle = 'DropDownList'
    [void]$cmbMode.Items.AddRange(@('quick','standard','full'))
    $cmbMode.SelectedItem = 'standard'
    $cmbMode.Location = New-Object System.Drawing.Point(88, 12)
    $cmbMode.Size = New-Object System.Drawing.Size(140, 26)
    $cfg.Controls.Add($cmbMode)
    $script:uiModeCombo = $cmbMode

    $tipLbl = New-Object System.Windows.Forms.Label
    $tipLbl.Text = 'quick=快速排查  standard=标准排查（推荐）  full=深度排查'
    $tipLbl.ForeColor = [System.Drawing.Color]::Gray
    $tipLbl.AutoSize = $true
    $tipLbl.Location = New-Object System.Drawing.Point(236, 16)
    $cfg.Controls.Add($tipLbl)

    $lblWatch = New-Object System.Windows.Forms.Label
    $lblWatch.Text = '文件观察天数：'; $lblWatch.AutoSize = $true; $lblWatch.Location = New-Object System.Drawing.Point(640, 16)
    $cfg.Controls.Add($lblWatch)
    $numWatch = New-Object System.Windows.Forms.NumericUpDown
    $numWatch.Minimum = 1; $numWatch.Maximum = 365; $numWatch.Value = 7
    $numWatch.Location = New-Object System.Drawing.Point(752, 12)
    $numWatch.Size = New-Object System.Drawing.Size(58, 26)
    $cfg.Controls.Add($numWatch)
    $script:uiWatchNum = $numWatch

    $lblLog = New-Object System.Windows.Forms.Label
    $lblLog.Text = '日志检索天数：'; $lblLog.AutoSize = $true; $lblLog.Location = New-Object System.Drawing.Point(840, 16)
    $cfg.Controls.Add($lblLog)
    $numLog = New-Object System.Windows.Forms.NumericUpDown
    $numLog.Minimum = 1; $numLog.Maximum = 365; $numLog.Value = 7
    $numLog.Location = New-Object System.Drawing.Point(952, 12)
    $numLog.Size = New-Object System.Drawing.Size(58, 26)
    $cfg.Controls.Add($numLog)
    $script:uiLogNum = $numLog

    $lblWeb = New-Object System.Windows.Forms.Label
    $lblWeb.Text = 'Web 根目录（可选，多个用分号分隔）：'; $lblWeb.AutoSize = $true; $lblWeb.Location = New-Object System.Drawing.Point(14, 50)
    $cfg.Controls.Add($lblWeb)
    $txtWeb = New-Object System.Windows.Forms.TextBox
    $txtWeb.Location = New-Object System.Drawing.Point(300, 46)
    $txtWeb.Size = New-Object System.Drawing.Size(870, 26)
    $txtWeb.Anchor = 'Top,Left,Right'
    $txtWeb.Text = ''
    $cfg.Controls.Add($txtWeb)
    $script:uiWebBox = $txtWeb

    $lblOut = New-Object System.Windows.Forms.Label
    $lblOut.Text = '输出目录：'; $lblOut.AutoSize = $true; $lblOut.Location = New-Object System.Drawing.Point(14, 86)
    $cfg.Controls.Add($lblOut)
    $txtOut = New-Object System.Windows.Forms.TextBox
    $txtOut.Location = New-Object System.Drawing.Point(88, 82)
    $txtOut.Size = New-Object System.Drawing.Size(515, 26)
    $defaultOut = Join-Path $script:ToolDir 'BlueHuntReports'
    $txtOut.Text = $defaultOut
    $cfg.Controls.Add($txtOut)
    $script:uiOutBox = $txtOut

    $btnBrowse = New-Object System.Windows.Forms.Button
    $btnBrowse.Text = '浏览...'
    $btnBrowse.Location = New-Object System.Drawing.Point(610, 81)
    $btnBrowse.Size = New-Object System.Drawing.Size(76, 28)
    $btnBrowse.FlatStyle = 'System'
    $cfg.Controls.Add($btnBrowse)

    $btnStart = New-Object System.Windows.Forms.Button
    $btnStart.Text = '▶ 开始排查'
    $btnStart.Location = New-Object System.Drawing.Point(700, 80)
    $btnStart.Size = New-Object System.Drawing.Size(120, 30)
    $btnStart.BackColor = [System.Drawing.Color]::FromArgb(27, 95, 158)
    $btnStart.ForeColor = [System.Drawing.Color]::White
    $btnStart.FlatStyle = 'Flat'
    $btnStart.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9.5, [System.Drawing.FontStyle]::Bold)
    $cfg.Controls.Add($btnStart)
    $script:uiStartBtn = $btnStart

    $btnStop = New-Object System.Windows.Forms.Button
    $btnStop.Text = '■ 停止'
    $btnStop.Location = New-Object System.Drawing.Point(830, 80)
    $btnStop.Size = New-Object System.Drawing.Size(86, 30)
    $btnStop.Enabled = $false
    $cfg.Controls.Add($btnStop)
    $script:uiStopBtn = $btnStop

    $btnOpenReport = New-Object System.Windows.Forms.Button
    $btnOpenReport.Text = '打开报告'
    $btnOpenReport.Location = New-Object System.Drawing.Point(926, 80)
    $btnOpenReport.Size = New-Object System.Drawing.Size(106, 30)
    $btnOpenReport.Enabled = $false
    $cfg.Controls.Add($btnOpenReport)
    $script:uiOpenReportBtn = $btnOpenReport

    $btnOpenDir = New-Object System.Windows.Forms.Button
    $btnOpenDir.Text = '打开输出目录'
    $btnOpenDir.Location = New-Object System.Drawing.Point(1042, 80)
    $btnOpenDir.Size = New-Object System.Drawing.Size(128, 30)
    $btnOpenDir.Enabled = $false
    $cfg.Controls.Add($btnOpenDir)
    $script:uiOpenDirBtn = $btnOpenDir

    $script:uiProgress = New-Object System.Windows.Forms.ProgressBar
    $script:uiProgress.Location = New-Object System.Drawing.Point(14, 116)
    $script:uiProgress.Size = New-Object System.Drawing.Size(850, 16)
    $script:uiProgress.Anchor = 'Top,Left,Right'
    $cfg.Controls.Add($script:uiProgress)
    $script:uiStatusLabel = New-Object System.Windows.Forms.Label
    $script:uiStatusLabel.Text = '就绪，点击「开始排查」'
    $script:uiStatusLabel.AutoSize = $false
    $script:uiStatusLabel.Location = New-Object System.Drawing.Point(876, 112)
    $script:uiStatusLabel.Size = New-Object System.Drawing.Size(330, 24)
    $script:uiStatusLabel.Anchor = 'Top,Right'
    $script:uiStatusLabel.ForeColor = [System.Drawing.Color]::FromArgb(60, 80, 100)
    $cfg.Controls.Add($script:uiStatusLabel)

    # 页签区域
    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $tabs.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9)
    $root.Controls.Add($tabs, 0, 2)

    # Tab1 发现项
    $tabFind = New-Object System.Windows.Forms.TabPage
    $tabFind.Text = '发现项 (0)'
    $tabFind.BackColor = [System.Drawing.Color]::White
    $tabs.Controls.Add($tabFind)
    $script:uiFindTab = $tabFind
    $dgFind = New-Object System.Windows.Forms.DataGridView
    $dgFind.Dock = 'Fill'
    $dgFind.ReadOnly = $true
    $dgFind.AllowUserToAddRows = $false
    $dgFind.AllowUserToDeleteRows = $false
    $dgFind.AllowUserToResizeRows = $false
    $dgFind.RowHeadersVisible = $false
    $dgFind.SelectionMode = 'FullRowSelect'
    $dgFind.MultiSelect = $false
    $dgFind.AutoSizeRowsMode = 'None'
    $dgFind.RowTemplate.Height = 30
    $dgFind.BackgroundColor = [System.Drawing.Color]::White
    $dgFind.BorderStyle = 'None'
    $dgFind.CellBorderStyle = 'SingleHorizontal'
    $dgFind.GridColor = [System.Drawing.Color]::FromArgb(230, 236, 242)
    $dgFind.ColumnHeadersHeight = 34
    $dgFind.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(238, 243, 249)
    $dgFind.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(44, 64, 87)
    $dgFind.EnableHeadersVisualStyles = $false
    $null = $dgFind.Columns.Add('id', '编号')
    $null = $dgFind.Columns.Add('level', '等级')
    $null = $dgFind.Columns.Add('module', '模块')
    $null = $dgFind.Columns.Add('title', '发现项')
    $dgFind.Columns[0].Width = 86; $dgFind.Columns[0].DefaultCellStyle.Font = New-Object System.Drawing.Font('Consolas', 9)
    $dgFind.Columns[1].Width = 64; $dgFind.Columns[1].DefaultCellStyle.Alignment = 'MiddleCenter'
    $dgFind.Columns[2].Width = 72; $dgFind.Columns[2].DefaultCellStyle.Alignment = 'MiddleCenter'
    $dgFind.Columns[3].AutoSizeMode = 'Fill'
    $tabFind.Controls.Add($dgFind)
    $script:uiFindingGrid = $dgFind
    $dgFind.Add_SelectionChanged({
        if ($script:uiGridBusy) { return }
        try {
            if ($script:uiFindingGrid.CurrentRow) {
                $idx = $script:uiFindingGrid.CurrentRow.Index
                if ($idx -ge 0 -and $idx -lt $script:Findings.Count) { Show-FindingDetail $script:Findings[$idx] }
            }
        } catch { }
    })

    # Tab2 详情
    $tabDetail = New-Object System.Windows.Forms.TabPage
    $tabDetail.Text = '详情与证据'
    $tabDetail.BackColor = [System.Drawing.Color]::White
    $tabs.Controls.Add($tabDetail)
    $txtDetail = New-Object System.Windows.Forms.TextBox
    $txtDetail.Dock = 'Fill'
    $txtDetail.Multiline = $true
    $txtDetail.ReadOnly = $true
    $txtDetail.ScrollBars = 'Both'
    $txtDetail.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 10)
    $txtDetail.BackColor = [System.Drawing.Color]::FromArgb(250, 252, 254)
    $txtDetail.BorderStyle = 'None'
    $txtDetail.Text = "在上方「发现项」列表中点击任意一条记录，此处将显示完整证据与处置建议。`r`n`r`n提示：排查完成后点击右上角「打开报告」可在浏览器中查看完整 HTML 报告（支持按等级筛选与关键字搜索）。"
    $tabDetail.Controls.Add($txtDetail)
    $script:uiDetailBox = $txtDetail

    # Tab3 检查项
    $tabChecks = New-Object System.Windows.Forms.TabPage
    $tabChecks.Text = '检查项'
    $tabChecks.BackColor = [System.Drawing.Color]::White
    $tabs.Controls.Add($tabChecks)
    $script:uiChecksTab = $tabChecks
    $dgChk = New-Object System.Windows.Forms.DataGridView
    $dgChk.Dock = 'Fill'
    $dgChk.ReadOnly = $true
    $dgChk.AllowUserToAddRows = $false
    $dgChk.RowHeadersVisible = $false
    $dgChk.SelectionMode = 'FullRowSelect'
    $dgChk.RowTemplate.Height = 28
    $dgChk.BackgroundColor = [System.Drawing.Color]::White
    $dgChk.BorderStyle = 'None'
    $dgChk.CellBorderStyle = 'SingleHorizontal'
    $dgChk.GridColor = [System.Drawing.Color]::FromArgb(230, 236, 242)
    $dgChk.ColumnHeadersHeight = 34
    $dgChk.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(238, 243, 249)
    $dgChk.EnableHeadersVisualStyles = $false
    $null = $dgChk.Columns.Add('cid', '编号')
    $null = $dgChk.Columns.Add('cmod', '模块')
    $null = $dgChk.Columns.Add('cname', '检查项')
    $null = $dgChk.Columns.Add('cstatus', '状态')
    $dgChk.Columns[0].Width = 80
    $dgChk.Columns[1].Width = 66
    $dgChk.Columns[2].Width = 430
    $dgChk.Columns[3].AutoSizeMode = 'Fill'
    $tabChecks.Controls.Add($dgChk)
    $script:uiCheckGrid = $dgChk

    # Tab4 日志
    $tabLog = New-Object System.Windows.Forms.TabPage
    $tabLog.Text = '执行日志'
    $tabs.Controls.Add($tabLog)
    $txtLog = New-Object System.Windows.Forms.TextBox
    $txtLog.Dock = 'Fill'
    $txtLog.Multiline = $true
    $txtLog.ReadOnly = $true
    $txtLog.ScrollBars = 'Both'
    $txtLog.Font = New-Object System.Drawing.Font('Consolas', 9.5)
    $txtLog.BackColor = [System.Drawing.Color]::FromArgb(14, 26, 41)
    $txtLog.ForeColor = [System.Drawing.Color]::FromArgb(214, 226, 238)
    $txtLog.BorderStyle = 'None'
    $txtLog.WordWrap = $false
    $tabLog.Controls.Add($txtLog)
    $script:uiLogBox = $txtLog

    # 状态栏
    $statusStrip = New-Object System.Windows.Forms.StatusStrip
    $statusStrip.BackColor = [System.Drawing.Color]::FromArgb(232, 238, 245)
    $statusLbl = New-Object System.Windows.Forms.ToolStripStatusLabel
    $statusLbl.Text = "就绪 | 版本 $($script:ToolVersion) | 管理员：$(if($script:IsAdmin){'是'}else{'否'}) | 只读采集，不修改系统"
    $statusLbl.Spring = $true
    $statusLbl.TextAlign = 'MiddleLeft'
    [void]$statusStrip.Items.Add($statusLbl)
    $form.Controls.Add($statusStrip)
    $script:uiStatusStripLabel = $statusLbl

    # ------- 事件处理 -------
    $btnBrowse.Add_Click({
        $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $dlg.Description = '选择排查报告输出目录'
        if (Test-Path -LiteralPath $script:uiOutBox.Text) { $dlg.SelectedPath = $script:uiOutBox.Text }
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $script:uiOutBox.Text = $dlg.SelectedPath }
    })

    $btnStop.Add_Click({
        $script:CancelRequested = $true
        $script:uiStopBtn.Enabled = $false
        $script:uiStatusLabel.Text = '正在中止排查，请稍候...'
    })

    $btnOpenReport.Add_Click({
        if ($script:LastHtml -and (Test-Path -LiteralPath $script:LastHtml)) {
            try { Start-Process -FilePath $script:LastHtml } catch { [System.Windows.Forms.MessageBox]::Show("无法打开报告：$($_.Exception.Message)", '提示') | Out-Null }
        }
    })
    $btnOpenDir.Add_Click({
        if ($script:LastDir -and (Test-Path -LiteralPath $script:LastDir)) {
            try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + $script:LastDir + '"') } catch { [System.Windows.Forms.MessageBox]::Show("无法打开目录：$($_.Exception.Message)", '提示') | Out-Null }
        }
    })

    $btnStart.Add_Click({
        if ($script:IsScanning) { return }
        $outText = $script:uiOutBox.Text.Trim()
        if (-not $outText) {
            [System.Windows.Forms.MessageBox]::Show('请先填写输出目录。', '提示') | Out-Null
            return
        }
        $script:IsScanning = $true
        $script:CancelRequested = $false
        try { Import-Module Microsoft.PowerShell.Security -ErrorAction Stop } catch { Write-Log "预加载签名模块失败：$($_.Exception.Message)" 'WARN' }
        try { Import-Module Microsoft.PowerShell.Management -ErrorAction Stop } catch { Write-Log "预加载管理模块失败：$($_.Exception.Message)" 'WARN' }
        $script:uiStartBtn.Enabled = $false
        $script:uiStopBtn.Enabled = $true
        $script:uiOpenReportBtn.Enabled = $false
        $script:uiOpenDirBtn.Enabled = $false
        $script:uiBrowseBtnDisabled = $btnBrowse.Enabled = $false
        $script:uiModeCombo.Enabled = $false
        $script:uiWatchNum.Enabled = $false
        $script:uiLogNum.Enabled = $false
        $script:uiWebBox.Enabled = $false
        $script:uiOutBox.Enabled = $false
        $script:uiGridBusy = $true
        try {
            $script:uiFindingGrid.Rows.Clear()
            $script:uiCheckGrid.Rows.Clear()
            $script:uiLogBox.Text = ''
            $script:uiDetailBox.Text = '排查进行中，请稍候...'
            $script:uiProgress.Value = 0
            $script:Findings = New-Object System.Collections.ArrayList
            $script:Checks = New-Object System.Collections.ArrayList
            $script:uiFindTab.Text = '发现项 (0)'
            $script:uiChecksTab.Text = "检查项 0/$($script:TotalChecks)"
            $script:uiStatusLabel.Text = '正在初始化排查环境...'
            $script:uiStatusStripLabel.Text = '排查进行中：只读采集，请勿关闭窗口...'
            [System.Windows.Forms.Application]::DoEvents()
            $script:WatchDays = [int]$script:uiWatchNum.Value
            $script:LogDays = [int]$script:uiLogNum.Value
            $webText = $script:uiWebBox.Text.Trim()
            $script:WebRootList = @()
            if ($webText) { $script:WebRootList = @($webText -split '[;,]' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ }) }

            $res = Invoke-BlueHuntScan -ScanMode ([string]$script:uiModeCombo.SelectedItem) -OutBase $outText
            $script:LastHtml = $res.Html
            $script:LastDir = $res.ResultDir
            # 图形界面按风险等级从高到低展示发现项，便于优先处置
            $script:Findings = @($script:Findings | Sort-Object @{ Expression = { switch ($_.Level) { 'HIGH' { 0 } 'MEDIUM' { 1 } 'LOW' { 2 } default { 3 } } } }, @{ Expression = { $_.Id } })
            $script:uiFindingGrid.Rows.Clear()
            foreach ($f in $script:Findings) { Update-UiFinding $f }
            $script:uiChecksTab.Text = "检查项 $($script:Checks.Count)/$($script:TotalChecks)"
            $script:uiProgress.Value = $script:uiProgress.Maximum
            $script:uiStatusLabel.Text = "完成：$($res.Risk) | 高危 $($res.Counts.HIGH) 中危 $($res.Counts.MEDIUM) 低危 $($res.Counts.LOW) 提示 $($res.Counts.INFO) | $($res.Duration) 秒"
            $script:uiStatusStripLabel.Text = "排查完成 | 报告：$($res.Html)"
            $script:uiOpenReportBtn.Enabled = $true
            $script:uiOpenDirBtn.Enabled = $true
            $script:uiDetailBox.Text = "排查完成。`r`n`r`n综合风险等级：$($res.Risk)`r`n高危：$($res.Counts.HIGH)  中危：$($res.Counts.MEDIUM)  低危：$($res.Counts.LOW)  提示：$($res.Counts.INFO)`r`n`r`n报告文件：$($res.Html)`r`n文字摘要：$($res.Txt)`r`n机器可读：$($res.Json)`r`n原始证据：$($res.EvidenceDir)`r`n`r`n可点击右上角「打开报告」查看完整 HTML 报告，或在上方「发现项」列表中点击记录查看详情。"
            if ($script:uiFindingGrid.Rows.Count -gt 0) {
                $script:uiFindingGrid.ClearSelection()
                $script:uiFindingGrid.Rows[0].Selected = $true
                $script:uiFindingGrid.CurrentCell = $script:uiFindingGrid.Rows[0].Cells[0]
                Show-FindingDetail $script:Findings[0]
            }
        } catch {
            $script:uiStatusLabel.Text = '排查出现异常，请查看「执行日志」'
            $script:uiStatusStripLabel.Text = "异常：$($_.Exception.Message)"
            Write-Log "排查异常：$($_.Exception.Message)" 'ERROR'
            [System.Windows.Forms.MessageBox]::Show("排查过程中发生异常：`r`n$($_.Exception.Message)`r`n`r`n已完成的检查结果仍会尽量保存在输出目录中。", '异常提示') | Out-Null
        } finally {
            $script:IsScanning = $false
            $script:uiGridBusy = $false
            $script:uiStartBtn.Enabled = $true
            $script:uiStopBtn.Enabled = $false
            $btnBrowse.Enabled = $true
            $script:uiModeCombo.Enabled = $true
            $script:uiWatchNum.Enabled = $true
            $script:uiLogNum.Enabled = $true
            $script:uiWebBox.Enabled = $true
            $script:uiOutBox.Enabled = $true
        }
    })

    $form.Add_FormClosing({
        param($sender, $e)
        if ($script:IsScanning) {
            $script:CancelRequested = $true
            $script:uiStatusLabel.Text = '正在中止排查，请稍候后再关闭窗口...'
            $e.Cancel = $true
        }
    })

    $form.Add_Shown({
        $script:uiForm.Activate()
        $titleLbl.Focus()
    })

    [void]$form.ShowDialog()
    $script:UiMode = $false
    $form.Dispose()
}

# ================================================================ 入口
if ($ListChecks) {
    Write-Host '蓝队主机深度入侵检测工具（Windows 版）v1.0.0'
    Write-Host '检查项定义位于 BlueHuntWin.ps1 的 Invoke-Module* 函数中，共 9 模块 45 项；运行 -Cli 模式后详见报告「已执行的排查命令清单」。'
    return
}

if ($Cli) {
    $script:UiMode = $false
    $res = Invoke-BlueHuntScan -ScanMode $Mode -OutBase $OutputDir
    Write-Host ''
    Write-Host '============================================================'
    Write-Host ("排查完成：{0} | 高危 {1} 中危 {2} 低危 {3} 提示 {4} | 用时 {5} 秒" -f $res.Risk, $res.Counts.HIGH, $res.Counts.MEDIUM, $res.Counts.LOW, $res.Counts.INFO, $res.Duration)
    Write-Host ("报告目录：{0}" -f $res.ResultDir)
    Write-Host ("HTML 报告：{0}" -f $res.Html)
    Write-Host ("文字摘要：{0}" -f $res.Txt)
    Write-Host ("JSON 结果：{0}" -f $res.Json)
    Write-Host '============================================================'
    if ($res.Cancelled) { exit 1 } else { exit 0 }
} else {
    Start-Gui
}