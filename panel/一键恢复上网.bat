@echo off
chcp 65001 >nul
title Guardline
set "GLFIX_SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t=[IO.File]::ReadAllText($env:GLFIX_SELF,[Text.Encoding]::UTF8); iex $t.Substring($t.LastIndexOf('#PS'+'BEGIN'))"
if errorlevel 1 pause
exit /b
#PSBEGIN
# 只处理“失效的代理设置”：先备份，再关闭，可以还原。不结束任何程序，不改路由器。
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$envKey  = 'HKCU:\Environment'
$bakDir  = Join-Path $env:LOCALAPPDATA 'GuardlineNetFix'
$test    = [bool]$env:GLFIX_TESTKEY   # 开发测试用：改到单独的注册表位置，不碰真实设置
if ($test) {
    $inetKey = "$env:GLFIX_TESTKEY\Inet"; $envKey = "$env:GLFIX_TESTKEY\Env"; $bakDir = $env:GLFIX_TESTDIR
}
$bakFile = Join-Path $bakDir 'backup.json'
$envNames = 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','SOCKS_PROXY','SOCKS5_PROXY'

function Say($t, $c = 'Gray') { Write-Host "  $t" -ForegroundColor $c }
function Get-Val($key, $name) {
    try { (Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction Stop).$name } catch { $null }
}
function Split-Proxy($s) {
    # 支持 127.0.0.1:7890、http://127.0.0.1:7890、http=...;https=...;socks=...
    $s = "$s".Trim(); if (-not $s) { return $null }
    $parts = @($s -split ';' | Where-Object { $_ })
    $p = @($parts | Where-Object { $_ -match '^https=' }) + @($parts | Where-Object { $_ -match '^http=' }) + $parts | Select-Object -First 1
    $socks = $p -match '^socks'
    $p = $p -replace '^(https?|socks5?|ftp)=', ''
    if ($p -match '^(?:[a-z0-9]+://)?(?:[^@/]*@)?(\[[^\]]+\]|[^:/]+):(\d+)') {
        return @{ Host = $Matches[1].Trim('[', ']'); Port = [int]$Matches[2]; Socks = $socks }
    }
    return $null
}
function Test-Port($h, $port) {
    $c = New-Object Net.Sockets.TcpClient
    try { return ($c.ConnectAsync($h, $port).Wait(2000) -and $c.Connected) } catch { return $false } finally { $c.Close() }
}
function Test-Local($h) { return @('127.0.0.1', 'localhost', '::1') -contains $h }
function Test-Url($url, $proxy) {
    $resp = $null
    try {
        $r = [Net.WebRequest]::Create($url)
        $r.Proxy = $proxy; $r.Timeout = 6000; $r.ReadWriteTimeout = 6000; $r.AllowAutoRedirect = $false
        $r.UserAgent = 'Mozilla/5.0'
        $resp = $r.GetResponse(); return $true
    } catch {
        $e = $_.Exception; while ($e.InnerException) { if ($e -is [Net.WebException]) { break }; $e = $e.InnerException }
        # 网站回了 4xx 也说明线路是通的；5xx 可能是代理自己报的错，不算通
        if ($e -is [Net.WebException] -and $e.Response) { $code = [int]$e.Response.StatusCode; $e.Response.Close(); return ($code -lt 500 -and $code -ne 407) }
        return $false
    } finally { if ($resp) { $resp.Close() } }
}
function Test-Any($urls, $proxy) { foreach ($u in $urls) { if (Test-Url $u $proxy) { return $true } }; return $false }
$abroad = 'https://www.google.com/generate_204', 'https://www.cloudflare.com/cdn-cgi/trace', 'https://github.com/'
$home_  = 'https://www.baidu.com/', 'https://www.qq.com/'
if ($env:GLFIX_ABROAD) { $abroad = @($env:GLFIX_ABROAD) }

function Send-Changed {
    if ($test) { return }
    try {
        Add-Type -Namespace GL -Name Net -MemberDefinition @'
[DllImport("wininet.dll")] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr h, uint m, IntPtr w, string l, uint f, uint t, out IntPtr r);
'@ -ErrorAction SilentlyContinue
        [void][GL.Net]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
        [void][GL.Net]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
        $o = [IntPtr]::Zero
        [void][GL.Net]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [IntPtr]::Zero, 'Environment', 2, 1000, [ref]$o)
    } catch { Say '设置已改好，但没能通知其他程序，重启电脑后会全部生效。' Yellow }
}
function Save-Backup($changes) {
    # 先写好备份，再改设置；备份写不进去就不会往下改
    [void](New-Item -ItemType Directory -Force -Path $bakDir)
    if (Test-Path -LiteralPath $bakFile) { Copy-Item -LiteralPath $bakFile (Join-Path $bakDir ('backup-{0:yyyyMMdd-HHmmss}.json' -f (Get-Date))) }
    ConvertTo-Json @($changes) -Depth 4 | Out-File -LiteralPath $bakFile -Encoding utf8
}
function Restore-Backup {
    $list = Get-Content -LiteralPath $bakFile -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($c in @($list)) {
        $key = if ($c.where -eq 'inet') { $inetKey } else { $envKey }
        $type = if ($c.name -eq 'ProxyEnable') { 'DWord' } else { 'String' }
        Set-ItemProperty -LiteralPath $key -Name $c.name -Value $c.value -Type $type
    }
    Send-Changed
}

try {
    Write-Host ''
    Write-Host '  一键恢复上网' -ForegroundColor Cyan
    Say '只检查并关闭失效的代理设置，改之前会先备份。'
    Write-Host ''

    Say '[1/3] 正在检查代理设置…' White
    $changes = @(); $manual = @()
    $directOk = $null

    $on  = [int](Get-Val $inetKey 'ProxyEnable')
    $srv = Get-Val $inetKey 'ProxyServer'
    if ($on -and $srv) {
        $p = Split-Proxy $srv
        if (-not $p) { Say "系统代理：$srv（格式看不懂，没有改动）" Yellow }
        elseif (-not (Test-Port $p.Host $p.Port)) {
            Say "系统代理：$srv 已开启，但没有程序在工作 → 需要关闭" Red
            $changes += @{ where = 'inet'; name = 'ProxyEnable'; value = 1 }
        } elseif ($p.Socks) { Say "系统代理：$srv 端口正常，没有改动" Green }
        else {
            $h = if ($p.Host -match ':') { "[$($p.Host)]" } else { $p.Host }
            if (Test-Any $abroad (New-Object Net.WebProxy("http://${h}:$($p.Port)"))) { Say "系统代理：$srv 工作正常，没有改动" Green }
            else {
                $directOk = Test-Any $abroad $null
                if ($directOk) {
                    Say "系统代理：$srv 开着但上不了外网，不走它反而能上 → 需要关闭" Red
                    $changes += @{ where = 'inet'; name = 'ProxyEnable'; value = 1 }
                } else { Say "系统代理：$srv 开着，但走不走它都上不了外网，没有改动" Yellow }
            }
        }
    } else { Say '系统代理：没有开启' Green }

    $pac = Get-Val $inetKey 'AutoConfigURL'
    if ($pac) {
        $u = $null
        if ([Uri]::TryCreate("$pac", 'Absolute', [ref]$u) -and (Test-Local $u.Host) -and -not (Test-Port $u.Host $u.Port)) {
            Say "自动代理脚本：$pac 打不开 → 需要关闭" Red
            $changes += @{ where = 'inet'; name = 'AutoConfigURL'; value = "$pac" }
        }
    }
    foreach ($n in $envNames) {
        $v = Get-Val $envKey $n
        $p = Split-Proxy $v
        if ($p -and (Test-Local $p.Host) -and -not (Test-Port $p.Host $p.Port)) {
            Say "环境变量 ${n}：$v 没有程序在工作 → 需要清除" Red
            $changes += @{ where = 'env'; name = $n; value = "$v" }
        }
    }

    # 下面几处要管理员或公司策略才能改，只提示
    if (-not $test) {
        foreach ($root in 'HKCU:', 'HKLM:') {
            $k = "$root\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
            if ([int](Get-Val $k 'ProxyEnable')) { $manual += '这台电脑的代理由管理策略固定，要请电脑管理员关闭。' }
        }
        $wh = (& netsh winhttp show proxy | Out-String)
        if ($wh -match '((?:127\.0\.0\.1|localhost):(\d+))' -and -not (Test-Port '127.0.0.1' ([int]$Matches[2]))) {
            $manual += "系统服务用的代理 $($Matches[1]) 也失效了。请用管理员身份打开终端，运行：netsh winhttp reset proxy"
        }
        foreach ($n in $envNames) {
            $v = Get-Val 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' $n
            $p = Split-Proxy $v
            if ($p -and (Test-Local $p.Host) -and -not (Test-Port $p.Host $p.Port)) { $manual += "系统环境变量 $n 指向失效的代理 $v，需要管理员删除。" }
        }
    }

    Write-Host ''
    Say '[2/3] 正在恢复…' White
    if ($changes.Count) {
        Save-Backup $changes
        foreach ($c in $changes) {
            if ($c.name -eq 'ProxyEnable') { Set-ItemProperty -LiteralPath $inetKey -Name ProxyEnable -Value 0 -Type DWord }
            elseif ($c.where -eq 'inet') { Remove-ItemProperty -LiteralPath $inetKey -Name $c.name }
            else { Remove-ItemProperty -LiteralPath $envKey -Name $c.name }
        }
        Send-Changed
        Say "已关闭 $($changes.Count) 处失效的代理，原设置已备份。" Green
    } else { Say '没有发现失效的代理，不需要改动。' Green }
    if (-not $test) { & ipconfig /flushdns | Out-Null; if ($LASTEXITCODE -eq 0) { Say '已清除 DNS 缓存。' Green } }

    Write-Host ''
    Say '[3/3] 正在测试上网（最多约半分钟）…' White
    # 按改完之后的实际设置来测
    $px = $null
    if ([int](Get-Val $inetKey 'ProxyEnable')) {
        $p = Split-Proxy (Get-Val $inetKey 'ProxyServer')
        if ($p -and -not $p.Socks) { $h = if ($p.Host -match ':') { "[$($p.Host)]" } else { $p.Host }; $px = New-Object Net.WebProxy("http://${h}:$($p.Port)") }
    }
    $okHome = Test-Any $home_ $px
    $okAbroad = if ($directOk) { $true } else { Test-Any $abroad $px }
    if ($okHome) { Say '国内网站：正常' Green } else { Say '国内网站：打不开' Red }
    if ($okAbroad) { Say '国外网站：正常' Green } else { Say '国外网站：打不开' Red }

    Write-Host ''
    if ($okAbroad) {
        Say '已经能上外网了。回到 Guardline 面板，点“本机出口”右边的蓝色刷新按钮。' Cyan
        if ($changes.Count) { Say '如果过一会儿又断了，是代理软件（例如 FlClash）又把系统代理打开了：在它里面关掉“系统代理”。' }
    } elseif ($okHome) {
        Say '电脑这边没问题了，是路由器的节点不通。' Yellow
        Say '请在 Guardline 面板打开“代理节点”，换一个能用的节点，再运行一次本脚本。' Yellow
    } else {
        Say '国内网站也打不开，请先检查 Wi-Fi 和路由器，重启路由器后再运行一次本脚本。' Yellow
    }
    foreach ($m in ($manual | Select-Object -Unique)) { Say "另外：$m" Yellow }

    Write-Host ''
    if (Test-Path -LiteralPath $bakFile) {
        $a = Read-Host '  按回车关闭；想还原成原来的代理设置，输入 R 再回车'
        if ("$a".Trim() -eq 'R') { Restore-Backup; Say '已还原成原来的设置。' Green; [void](Read-Host '  按回车关闭') }
    } else { [void](Read-Host '  按回车关闭') }
    exit 0
} catch {
    Write-Host ''
    Say "没有完成：$($_.Exception.Message)" Red
    Say '请把这个窗口截图发给我。' Yellow
    exit 1
}
