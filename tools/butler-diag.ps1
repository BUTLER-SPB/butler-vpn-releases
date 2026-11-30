<#
  Butler — диагностика: почему сайты идут мимо туннеля.
  Только чтение: ничего не меняет в системе. Прав администратора не требует.

  Запуск (PowerShell):
    irm https://raw.githubusercontent.com/BUTLER-SPB/butler-vpn-releases/main/tools/butler-diag.ps1 | iex
  Откроется окно: мышкой отметьте сервисы для проверки (Claude, ChatGPT, YouTube и др.) и/или впишите свои сайты.
  С выбранными сайтами без окна:
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/BUTLER-SPB/butler-vpn-releases/main/tools/butler-diag.ps1))) -Sites youtube.com,chatgpt.com

  Итог: анализ на экране + отчёт на Рабочем столе (butler-diag-ДАТА.txt), он же копируется в буфер обмена.
  В отчёт НЕ попадают ссылки подписок, ключи, пароли и токены.
#>
param(
  [string[]]$Sites,
  [switch]$NoPrompt
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 } catch {
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
}

$ScriptVersion = '1.1.1'
$Report   = New-Object System.Collections.Generic.List[string]
$Findings = New-Object System.Collections.Generic.List[object]

function Out-R([string]$s = '') { $Report.Add($s); Write-Host $s }
function Section([string]$t) { Out-R ''; Out-R ('=== ' + $t + ' ' + ('=' * [Math]::Max(3, 60 - $t.Length))) }
function Add-Finding([string]$level, [string]$title, [string]$fix) {
  $Findings.Add([pscustomobject]@{ Level = $level; Title = $title; Fix = $fix })
}
function Mask([string]$s) {
  if (-not $s) { return $s }
  $s = [regex]::Replace($s, '(?i)(https?|vless|vmess|trojan|ss|hysteria2|hy2|tuic|naive\+https|mierus?|tt|butlervpn[a-z\-]*)://\S+', '$1://***')
  $s = [regex]::Replace($s, '(?i)(token|secret|password|passwd|psk|key|auth)(["'':= ]+)[^\s"'',;]+', '$1$2***')
  return $s
}
function Is-Private([string]$ip) {
  return ($ip -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)' -or $ip -match '^(fe80|fc|fd|::1)')
}
function Is-FakeIP([string]$ip) { return ($ip -match '^198\.(18|19)\.') }

# Известные адаптеры туннеля ButlerVPN (mihomo TUN) и сторонних VPN/прокси
$TunNamePattern   = '(?i)^(Meta|Mihomo|ButlerVPN|Butler)( Tunnel)?$|mihomo|Meta Tunnel|wintun.*(meta|butler)'
$OtherVpnPattern  = '(?i)wireguard|openvpn|tap-windows|wintun|amnezia|outline|warp|cloudflare|zerotier|tailscale|hamachi|radmin|nordlynx|nord|express|proton|kaspersky|windscribe|surfshark|hotspot shield|psiphon|sing-?box|v2ray|xray|clash|hiddify|nekoray|wiresock|softether|forti|cisco anyconnect|globalprotect|pulse|checkpoint|sonicwall|zscaler'
$OtherProcNames   = @('v2rayN','v2ray','xray','sing-box','clash','clash-verge','clash-meta','verge-mihomo','mihomo-party','nekoray','nekobox','Hiddify','HiddifyCli','Throne','Karing','AmneziaVPN','Outline','Psiphon3','psiphon-tunnel-core','warp-svc','Cloudflare WARP','wireguard','openvpn','openvpn-gui','tailscaled','zerotier-one_x64','Proxifier','Fiddler','Charles','mitmproxy','goodbyedpi','winws','winws2','zapret','ProtonVPN','NordVPN','ExpressVPN','windscribe','Surfshark','kavvpn','ksde','Hamachi','RvRvpnGui','wiresock-client','privoxy','tor','polipo','shadowsocks','Shadowsocks')

# ---------------------------------------------------------------------------
Out-R ("Butler диагностика v{0} · {1}" -f $ScriptVersion, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))

# Наборы сайтов для проверки (группа → домены). Первые три отмечены по умолчанию.
$SiteGroups = [ordered]@{
  'Claude / Anthropic' = @('claude.ai','claude.com','anthropic.com','api.anthropic.com','console.anthropic.com','statsig.anthropic.com','docs.claude.com','support.claude.com')
  'ChatGPT / OpenAI'   = @('chatgpt.com','chat.openai.com','openai.com','api.openai.com','auth.openai.com','cdn.oaistatic.com','files.oaiusercontent.com')
  'YouTube'            = @('youtube.com','www.youtube.com','youtu.be','youtubei.googleapis.com','i.ytimg.com','yt3.ggpht.com','redirector.googlevideo.com')
  'Google / Gemini'    = @('google.com','gemini.google.com','accounts.google.com')
  'Instagram / Facebook' = @('instagram.com','static.cdninstagram.com','facebook.com')
  'X (Twitter)'        = @('x.com','twitter.com','abs.twimg.com')
  'Telegram'           = @('telegram.org','web.telegram.org')
  'Discord'            = @('discord.com','gateway.discord.gg')
  'WhatsApp'           = @('web.whatsapp.com')
  'Российские сайты (контроль)' = @('yandex.ru','2ip.ru','gosuslugi.ru')
}
$DefaultGroups = @('Claude / Anthropic','ChatGPT / OpenAI','YouTube')

function Select-SitesGui {
  try {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
  } catch { return $null }
  try { [System.Windows.Forms.Application]::EnableVisualStyles() } catch {}
  $form = New-Object System.Windows.Forms.Form
  $form.Text = 'Butler — что проверить'
  $form.Size = New-Object System.Drawing.Size(460, 600)
  $form.StartPosition = 'CenterScreen'
  $form.TopMost = $true
  $form.AutoScaleMode = 'Dpi'
  $form.Font = New-Object System.Drawing.Font('Segoe UI', 10)
  $form.MinimumSize = New-Object System.Drawing.Size(380, 420)

  $lbl = New-Object System.Windows.Forms.Label
  $lbl.Text = 'Отметьте сервисы, которые открываются мимо туннеля (или все, что хотите проверить):'
  $lbl.Dock = 'Top'; $lbl.Height = 44; $lbl.Padding = New-Object System.Windows.Forms.Padding(8, 8, 8, 0)

  $tree = New-Object System.Windows.Forms.TreeView
  $tree.CheckBoxes = $true; $tree.Dock = 'Fill'; $tree.ShowLines = $false; $tree.HideSelection = $true
  foreach ($g in $SiteGroups.Keys) {
    $n = $tree.Nodes.Add($g)
    foreach ($d in $SiteGroups[$g]) { [void]$n.Nodes.Add($d) }
    if ($DefaultGroups -contains $g) { $n.Checked = $true; foreach ($c in $n.Nodes) { $c.Checked = $true } }
  }
  $tree.Tag = $false
  $tree.add_AfterCheck({
    param($sender, $e)
    if ($sender.Tag) { return }
    $sender.Tag = $true
    try {
      foreach ($c in $e.Node.Nodes) { $c.Checked = $e.Node.Checked }
      if ($e.Node.Parent) {
        $any = $false; foreach ($c in $e.Node.Parent.Nodes) { if ($c.Checked) { $any = $true } }
        $e.Node.Parent.Checked = $any
      }
    } finally { $sender.Tag = $false }
  })

  # Нижняя часть — без абсолютных координат, чтобы кнопки не уезжали при масштабе 125–200%
  $bottom = New-Object System.Windows.Forms.TableLayoutPanel
  $bottom.Dock = 'Bottom'; $bottom.AutoSize = $true; $bottom.AutoSizeMode = 'GrowAndShrink'
  $bottom.ColumnCount = 1; $bottom.RowCount = 3
  $bottom.Padding = New-Object System.Windows.Forms.Padding(8, 6, 8, 8)
  [void]$bottom.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
  $lbl2 = New-Object System.Windows.Forms.Label
  $lbl2.Text = 'Свои сайты (через запятую):'; $lbl2.AutoSize = $true
  $txt = New-Object System.Windows.Forms.TextBox
  $txt.Dock = 'Fill'
  $btnRow = New-Object System.Windows.Forms.FlowLayoutPanel
  $btnRow.FlowDirection = 'RightToLeft'; $btnRow.Dock = 'Fill'; $btnRow.AutoSize = $true; $btnRow.WrapContents = $false
  $btnRow.Margin = New-Object System.Windows.Forms.Padding(0, 8, 0, 0)
  $btnOk = New-Object System.Windows.Forms.Button
  $btnOk.Text = 'Далее  →'; $btnOk.AutoSize = $true; $btnOk.MinimumSize = New-Object System.Drawing.Size(110, 34)
  $btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
  $btnCancel = New-Object System.Windows.Forms.Button
  $btnCancel.Text = 'Отмена'; $btnCancel.AutoSize = $true; $btnCancel.MinimumSize = New-Object System.Drawing.Size(90, 34)
  $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
  $btnAll = New-Object System.Windows.Forms.Button
  $btnAll.Text = 'Отметить всё'; $btnAll.AutoSize = $true; $btnAll.MinimumSize = New-Object System.Drawing.Size(110, 34)
  $btnAll.add_Click({ param($sender, $e)
    foreach ($ctl in $sender.FindForm().Controls) { if ($ctl -is [System.Windows.Forms.TreeView]) { foreach ($n in $ctl.Nodes) { $n.Checked = $true } } }
  })
  $btnRow.Controls.Add($btnOk); $btnRow.Controls.Add($btnCancel); $btnRow.Controls.Add($btnAll)
  $bottom.Controls.Add($lbl2, 0, 0); $bottom.Controls.Add($txt, 0, 1); $bottom.Controls.Add($btnRow, 0, 2)
  $form.AcceptButton = $btnOk; $form.CancelButton = $btnCancel

  $form.Controls.Add($tree); $form.Controls.Add($bottom); $form.Controls.Add($lbl)
  $tree.ExpandAll(); if ($tree.Nodes.Count -gt 0) { $tree.Nodes[0].EnsureVisible() }
  foreach ($n in $tree.Nodes) { if (-not $n.Checked) { $n.Collapse() } }

  $form.add_Shown({ param($sender, $e) $sender.Activate() })
  $res = $form.ShowDialog()
  if ($res -ne [System.Windows.Forms.DialogResult]::OK) { $form.Dispose(); return ,@() }
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($n in $tree.Nodes) { foreach ($c in $n.Nodes) { if ($c.Checked) { $out.Add($c.Text) } } }
  if ($txt.Text) { foreach ($x in ($txt.Text -split '[,; ]+')) { if ($x) { $out.Add($x) } } }
  $form.Dispose()
  return ,$out.ToArray()
}

function Select-SitesConsole {
  Write-Host ''
  Write-Host 'Что проверить? Введите номера через запятую (Enter — 1,2,3), свои сайты можно дописать словами:' -ForegroundColor Cyan
  $keys = @($SiteGroups.Keys)
  for ($i = 0; $i -lt $keys.Count; $i++) { Write-Host ("  {0,2}. {1}" -f ($i + 1), $keys[$i]) }
  $inp = Read-Host '>'
  if (-not $inp -or -not $inp.Trim()) { $inp = '1,2,3' }
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($tok in ($inp -split '[,; ]+')) {
    if (-not $tok) { continue }
    $num = 0
    if ([int]::TryParse($tok, [ref]$num) -and $num -ge 1 -and $num -le $keys.Count) { foreach ($d in $SiteGroups[$keys[$num - 1]]) { $out.Add($d) } }
    elseif ($tok -match '\.') { $out.Add($tok) }
  }
  return ,$out.ToArray()
}

if (-not $Sites -or $Sites.Count -eq 0) {
  $picked = $null
  if (-not $NoPrompt) {
    $picked = Select-SitesGui
    if ($null -eq $picked) { $picked = Select-SitesConsole }
    elseif ($picked.Count -eq 0) { Write-Host 'Проверка отменена.' -ForegroundColor Yellow; return }
  }
  if ($picked -and $picked.Count -gt 0) { $Sites = $picked }
  else { $Sites = @(); foreach ($g in $DefaultGroups) { $Sites += $SiteGroups[$g] } }
}
$Sites = $Sites | ForEach-Object { ($_ -replace '^(?i)https?://', '' -replace '/.*$', '').Trim().ToLower() } | Where-Object { $_ } | Select-Object -Unique

# ---------------------------------------------------------------------------
Section 'Система'
$os = Get-CimInstance Win32_OperatingSystem
Out-R ("Windows: {0} {1} (сборка {2}), {3}" -f $os.Caption, $os.Version, $os.BuildNumber, $env:PROCESSOR_ARCHITECTURE)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Out-R ("PowerShell: {0}; запуск от администратора: {1}" -f $PSVersionTable.PSVersion, $isAdmin)

# ---------------------------------------------------------------------------
Section 'Butler (приложение)'
$appProcs = Get-Process -Name ButlerVPN, mihomo, naive, trusttunnel_client, winws2 -ErrorAction SilentlyContinue
if ($appProcs) {
  foreach ($p in $appProcs) {
    $ver = ''
    try { $ver = $p.MainModule.FileVersionInfo.ProductVersion } catch {}
    Out-R ("Процесс: {0} (pid {1}) {2} {3}" -f $p.ProcessName, $p.Id, $ver, $(try { $p.Path } catch { '' }))
  }
} else {
  Out-R 'Процессы ButlerVPN/mihomo не найдены.'
}
$butlerRunning = [bool]($appProcs | Where-Object { $_.ProcessName -eq 'ButlerVPN' })
$coreRunning   = [bool]($appProcs | Where-Object { $_.ProcessName -eq 'mihomo' })
if (-not $butlerRunning) {
  Add-Finding 'КРИТИЧНО' 'Приложение Butler не запущено.' 'Запустите Butler и нажмите «Подключить», затем повторите проверку.'
} elseif (-not $coreRunning) {
  Add-Finding 'КРИТИЧНО' 'Приложение открыто, но ядро (mihomo) не запущено — подключения нет.' 'Нажмите «Подключить». Если не подключается — пришлите этот отчёт.'
}

# Настройки приложения (только не-секретные поля)
$cfgPath = Join-Path $env:APPDATA 'ButlerVPN\config.json'
$cfg = $null; $mode = ''
if (Test-Path $cfgPath) {
  try { $cfg = Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
}
$secretKeyRx = '(?i)(^|_)(token|tokens|secret|password|passwd|pass|psk|key|keys|url|urls|link|links|raw|cert|login|user|username|cred|creds|blob|enc|hidden|alias|aliases|selected|input|code|sig)($|_)'
function Dump-Cfg($obj, [string]$prefix, [int]$depth) {
  if ($depth -gt 2 -or $null -eq $obj) { return }
  foreach ($pr in $obj.PSObject.Properties) {
    $k = $pr.Name; $v = $pr.Value; $full = if ($prefix) { "$prefix.$k" } else { $k }
    if ($k -match $secretKeyRx) { continue }
    if ($v -is [bool] -or $v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal]) {
      Out-R ("  {0} = {1}" -f $full, $v)
    } elseif ($v -is [string]) {
      if ($v.Length -le 40 -and $v -notmatch '://|[A-Za-z0-9+/=_\-]{24,}') { Out-R ("  {0} = {1}" -f $full, $v) }
    } elseif ($v -is [System.Management.Automation.PSCustomObject]) {
      Dump-Cfg $v $full ($depth + 1)
    } elseif ($v -is [System.Array]) {
      $short = @($v | Where-Object { $_ -is [string] -and $_.Length -le 40 -and $_ -notmatch '://|[A-Za-z0-9+/=_\-]{24,}' })
      if ($short.Count -gt 0 -and $short.Count -eq @($v).Count) { Out-R ("  {0} = [{1}]" -f $full, ($short -join ', ')) }
      else { Out-R ("  {0} = [{1} эл.]" -f $full, @($v).Count) }
    }
  }
}
if ($cfg) {
  Out-R 'Настройки (без секретов):'
  Dump-Cfg $cfg '' 0
  $mode = [string]$cfg.mode
} else {
  Out-R ("Файл настроек не найден: {0}" -f $cfgPath)
}

# Хвост журнала приложения (маскируем)
$logPath = Join-Path $env:APPDATA 'ButlerVPN\butler-vpn.log'
if (Test-Path $logPath) {
  Out-R ''
  Out-R 'Журнал приложения (последние 25 строк, секреты скрыты):'
  Get-Content $logPath -Tail 25 -Encoding UTF8 | ForEach-Object { Out-R ('  ' + (Mask $_)) }
}

# ---------------------------------------------------------------------------
Section 'Сетевые адаптеры'
$adapters = Get-NetAdapter -IncludeHidden | Where-Object { $_.Status -eq 'Up' } | Sort-Object ifIndex
$tunIf = $null
foreach ($a in $adapters) {
  $ips = (Get-NetIPAddress -InterfaceIndex $a.ifIndex | Where-Object { $_.AddressFamily -eq 'IPv4' -or $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -ExpandProperty IPAddress) -join ', '
  $tag = ''
  if ($a.Name -match $TunNamePattern -or $a.InterfaceDescription -match $TunNamePattern) { $tag = '  <-- туннель Butler'; if (-not $tunIf) { $tunIf = $a } }
  elseif ($a.Name -match $OtherVpnPattern -or $a.InterfaceDescription -match $OtherVpnPattern) { $tag = '  <-- сторонний VPN/виртуальный' }
  Out-R ("[{0}] {1} — {2} | {3}{4}" -f $a.ifIndex, $a.Name, $a.InterfaceDescription, $ips, $tag)
}
# Если не нашли по имени — ищем адаптер с адресом 198.18.x (fake-ip сеть TUN)
if (-not $tunIf) {
  $cand = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { Is-FakeIP $_.IPAddress } | Select-Object -First 1
  if ($cand) { $tunIf = $adapters | Where-Object { $_.ifIndex -eq $cand.InterfaceIndex } | Select-Object -First 1; if ($tunIf) { Out-R ("Туннель определён по адресу 198.18.x: [{0}] {1}" -f $tunIf.ifIndex, $tunIf.Name) } }
}
$otherVpnUp = @($adapters | Where-Object { ($_.Name -match $OtherVpnPattern -or $_.InterfaceDescription -match $OtherVpnPattern) -and ($tunIf -eq $null -or $_.ifIndex -ne $tunIf.ifIndex) })

# ---------------------------------------------------------------------------
Section 'Маршруты по умолчанию'
foreach ($fam in @('IPv4','IPv6')) {
  $pref = if ($fam -eq 'IPv4') { '0.0.0.0/0' } else { '::/0' }
  $routes = Get-NetRoute -DestinationPrefix $pref -AddressFamily $fam | Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily $fam).InterfaceMetric }
  foreach ($r in $routes) {
    $im = (Get-NetIPInterface -InterfaceIndex $r.ifIndex -AddressFamily $fam).InterfaceMetric
    Out-R ("{0} {1} via {2} [{3}] {4} metric {5}+{6}" -f $fam, $r.DestinationPrefix, $r.NextHop, $r.ifIndex, $r.InterfaceAlias, $r.RouteMetric, $im)
  }
  # Частичные «половинки» 0/1 + 128/1 (так часто ставят VPN)
  $halves = Get-NetRoute -AddressFamily $fam | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1') }
  foreach ($h in $halves) { Out-R ("{0} {1} via {2} [{3}] {4}" -f $fam, $h.DestinationPrefix, $h.NextHop, $h.ifIndex, $h.InterfaceAlias) }
}
$best4 = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object { $_.InterfaceIndex } | Select-Object -First 1
if ($best4) { Out-R ("Лучший маршрут до 1.1.1.1: [{0}] {1}" -f $best4.InterfaceIndex, $best4.InterfaceAlias) }
$best6 = Find-NetRoute -RemoteIPAddress 2606:4700:4700::1111 | Where-Object { $_.InterfaceIndex } | Select-Object -First 1
if ($best6) { Out-R ("Лучший маршрут IPv6 до 2606:4700:4700::1111: [{0}] {1}" -f $best6.InterfaceIndex, $best6.InterfaceAlias) }

if ($mode -eq 'tun' -or ($tunIf -and $mode -ne 'proxy')) {
  if (-not $tunIf) {
    if ($coreRunning) { Add-Finding 'КРИТИЧНО' 'Режим «Весь трафик (TUN)», но адаптер туннеля не найден.' 'Переподключитесь в Butler. Если адаптер не появляется — запустите Butler от имени администратора и пришлите отчёт.' }
  } elseif ($best4 -and $best4.InterfaceIndex -ne $tunIf.ifIndex) {
    Add-Finding 'КРИТИЧНО' ("Интернет-трафик (IPv4) идёт не через туннель Butler, а через «{0}»." -f $best4.InterfaceAlias) 'Обычно это другой VPN/виртуальная сеть с более приоритетным маршрутом. Отключите другие VPN (WireGuard, OpenVPN, WARP, ZeroTier с маршрутом по умолчанию и т.п.) и переподключите Butler.'
  }
  if ($best6 -and $tunIf -and $best6.InterfaceIndex -ne $tunIf.ifIndex) {
    $v6glob = Get-NetIPAddress -AddressFamily IPv6 | Where-Object { $_.PrefixOrigin -in @('RouterAdvertisement','Dhcp','Manual') -and $_.IPAddress -notmatch '^(fe80|fd|fc)' -and $_.InterfaceIndex -eq $best6.InterfaceIndex }
    if ($v6glob) {
      Add-Finding 'ВАЖНО' ("У вас есть IPv6, и IPv6-трафик идёт мимо туннеля через «{0}»." -f $best6.InterfaceAlias) 'Сайты с IPv6 (YouTube, Google, Facebook и др.) могут открываться напрямую. Временное решение: отключить IPv6 на сетевом адаптере (Свойства адаптера → снять галку «IP версии 6»). Сообщите нам — исправим в приложении.'
    }
  }
}

# ---------------------------------------------------------------------------
Section 'Системный прокси'
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$pEnable = [int]$inet.ProxyEnable; $pServer = [string]$inet.ProxyServer; $pac = [string]$inet.AutoConfigURL; $pOverride = [string]$inet.ProxyOverride
Out-R ("WinINet: ProxyEnable={0}; ProxyServer={1}; AutoConfigURL={2}; ProxyOverride={3}" -f $pEnable, $pServer, (Mask $pac), $pOverride)
$dcs = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections').DefaultConnectionSettings
if ($dcs -and $dcs.Length -gt 8) { Out-R ("Автоопределение параметров (WPAD): {0}" -f $(if (($dcs[8] -band 8) -eq 8) { 'вкл' } else { 'выкл' })) }
$winhttp = (netsh winhttp show proxy) -join ' '
Out-R ("WinHTTP: {0}" -f ($winhttp -replace '\s+', ' ').Trim())
foreach ($ev in @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY','http_proxy','https_proxy','all_proxy')) {
  $val = [Environment]::GetEnvironmentVariable($ev, 'User'); if (-not $val) { $val = [Environment]::GetEnvironmentVariable($ev, 'Machine') }
  if ($val) { Out-R ("Переменная окружения {0}={1}" -f $ev, (Mask $val)) ; Add-Finding 'ВАЖНО' ("Задана переменная окружения {0} — часть программ пойдёт через этот прокси." -f $ev) 'Если не настраивали специально — удалите переменную (Параметры → Система → О программе → Доп. параметры → Переменные среды).' }
}
if ($pEnable -eq 1 -and $pServer) {
  $ours = ($pServer -match '^(http=|https=)?(127\.0\.0\.1|localhost):\d+')
  if (-not $ours) {
    Add-Finding 'КРИТИЧНО' ("Включён системный прокси {0} — это не Butler." -f $pServer) 'Браузеры и многие программы идут в этот прокси, а не в туннель. Отключите его: Параметры → Сеть и Интернет → Прокси → «Использовать прокси-сервер» = Выкл (или закройте программу, которая его включила).'
  } elseif ($mode -eq 'tun') {
    Add-Finding 'ВАЖНО' ("Включён локальный системный прокси {0}, хотя Butler работает в режиме TUN." -f $pServer) 'Если это не Butler (другая программа: v2rayN, Clash, Hiddify, Fiddler…) — трафик браузера уходит в неё. Закройте её или отключите прокси в Параметрах → Прокси.'
  }
} elseif ($mode -eq 'proxy') {
  Add-Finding 'ВАЖНО' 'Butler в режиме «Системный прокси», но системный прокси выключен.' 'Переподключитесь в Butler или переключите режим на «Весь трафик (TUN)».'
}
if ($pac) { Add-Finding 'ВАЖНО' 'Задан PAC-скрипт автонастройки прокси (AutoConfigURL) — он может отправлять часть сайтов мимо туннеля.' 'Параметры → Сеть и Интернет → Прокси → «Использовать сценарий настройки» = Выкл, если не настраивали специально.' }
if ($winhttp -and $winhttp -notmatch '(?i)direct access|прямой доступ') { Add-Finding 'ИНФО' 'В WinHTTP задан прокси (системные службы и некоторые программы пойдут через него).' 'Сброс (от администратора): netsh winhttp reset proxy' }
if ($mode -eq 'proxy') {
  Add-Finding 'ВАЖНО' 'Butler работает в режиме «Системный прокси»: через туннель идут только программы, которые используют системный прокси (браузеры). Telegram Desktop, игры, Firefox со своими настройками, многие приложения идут напрямую.' 'Переключите в Butler: Настройки → Режим → «Весь трафик (TUN)».'
}

# ---------------------------------------------------------------------------
Section 'Другие VPN / прокси / обход блокировок'
$procs = Get-Process | Where-Object { $OtherProcNames -contains $_.ProcessName }
if ($procs) {
  foreach ($p in $procs) { Out-R ("Процесс: {0} (pid {1}) {2}" -f $p.ProcessName, $p.Id, $(try { $p.Path } catch { '' })) }
  Add-Finding 'ВАЖНО' ("Запущены сторонние VPN/прокси программы: {0}." -f (($procs | Select-Object -ExpandProperty ProcessName -Unique) -join ', ')) 'Закройте их (в том числе из трея) и переподключите Butler — две программы перехвата трафика мешают друг другу.'
} else { Out-R 'Сторонних VPN/прокси процессов не найдено.' }
if ($otherVpnUp.Count -gt 0) {
  foreach ($a in $otherVpnUp) { Out-R ("Активный адаптер: [{0}] {1} — {2}" -f $a.ifIndex, $a.Name, $a.InterfaceDescription) }
}
$svc = Get-Service | Where-Object { $_.Status -eq 'Running' -and ($_.Name -match '(?i)wireguard|openvpn|warp|cloudflare|zerotier|tailscale|goodbyedpi|zapret|windivert|winws|psiphon|amnezia|proton|nord|express|windscribe|surfshark|kaspersky.*vpn' -or $_.DisplayName -match '(?i)VPN') }
foreach ($s in $svc) { Out-R ("Служба: {0} ({1})" -f $s.Name, $s.DisplayName) }
if ($svc) { Add-Finding 'ИНФО' ("Работают службы других VPN/обхода: {0}." -f (($svc | Select-Object -ExpandProperty Name) -join ', ')) 'Если они не нужны — остановите или отключите их автозапуск.' }

# ---------------------------------------------------------------------------
Section 'DNS'
Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -and ($adapters.ifIndex -contains $_.InterfaceIndex) } | ForEach-Object {
  Out-R ("[{0}] {1} {2}: {3}" -f $_.InterfaceIndex, $_.InterfaceAlias, $_.AddressFamily, ($_.ServerAddresses -join ', '))
}
$doh = Get-DnsClientDohServerAddress
if ($doh) { Out-R ("Windows DoH серверы заданы: {0}" -f (($doh | Select-Object -ExpandProperty ServerAddress) -join ', ')) }
$nrpt = Get-DnsClientNrptRule
foreach ($n in $nrpt) { Out-R ("NRPT: {0} -> {1}" -f (($n.Namespace) -join ','), (($n.NameServers) -join ',')) }

# Политики браузеров
$pol = @(
  @{ N = 'Chrome (HKLM)'; P = 'HKLM:\SOFTWARE\Policies\Google\Chrome' },
  @{ N = 'Chrome (HKCU)'; P = 'HKCU:\SOFTWARE\Policies\Google\Chrome' },
  @{ N = 'Edge (HKLM)';   P = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' },
  @{ N = 'Edge (HKCU)';   P = 'HKCU:\SOFTWARE\Policies\Microsoft\Edge' },
  @{ N = 'Yandex (HKLM)'; P = 'HKLM:\SOFTWARE\Policies\YandexBrowser' },
  @{ N = 'Yandex (HKCU)'; P = 'HKCU:\SOFTWARE\Policies\YandexBrowser' }
)
foreach ($b in $pol) {
  $k = Get-ItemProperty $b.P
  if ($k) {
    foreach ($nm in @('ProxyMode','ProxyServer','ProxyPacUrl','ProxySettings','DnsOverHttpsMode','DnsOverHttpsTemplates','BuiltInDnsClientEnabled')) {
      if ($k.PSObject.Properties[$nm]) { Out-R ("Политика {0}: {1}={2}" -f $b.N, $nm, (Mask ([string]$k.$nm))) }
    }
    if ($k.PSObject.Properties['ProxyMode'] -or $k.PSObject.Properties['ProxyServer'] -or $k.PSObject.Properties['ProxyPacUrl'] -or $k.PSObject.Properties['ProxySettings']) {
      Add-Finding 'ВАЖНО' ("В браузере {0} прокси задан политикой (часто так делают расширения/«ускорители»/обходчики)." -f $b.N) 'Удалите политику или программу, которая её поставила; проверьте в браузере chrome://policy (edge://policy).'
    }
  }
}
# Firefox
$ffRoot = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
if (Test-Path $ffRoot) {
  Get-ChildItem $ffRoot -Directory | ForEach-Object {
    $pj = Join-Path $_.FullName 'prefs.js'
    if (Test-Path $pj) {
      $pt = Get-Content $pj -Raw
      $ptype = ([regex]::Match($pt, 'network\.proxy\.type",\s*(\d+)')).Groups[1].Value
      $trr   = ([regex]::Match($pt, 'network\.trr\.mode",\s*(\d+)')).Groups[1].Value
      Out-R ("Firefox профиль {0}: network.proxy.type={1}; network.trr.mode={2}" -f $_.Name, $(if ($ptype) { $ptype } else { '5 (системный, по умолч.)' }), $(if ($trr) { $trr } else { 'по умолч.' }))
      if ($ptype -in @('1','2')) { Add-Finding 'ВАЖНО' 'В Firefox задан свой прокси (ручной или PAC) — он не использует настройки Butler.' 'Firefox → Настройки → Параметры сети → «Использовать системные настройки прокси» или «Без прокси» (в режиме TUN).' }
      if ($ptype -eq '0' -and $mode -eq 'proxy') { Add-Finding 'ВАЖНО' 'В Firefox выбран режим «Без прокси», а Butler в режиме «Системный прокси» — Firefox идёт напрямую.' 'Firefox → Параметры сети → «Использовать системные настройки прокси», либо Butler в режим TUN.' }
    }
  }
}

# hosts
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$hostsLines = @(Get-Content $hostsPath | Where-Object { $_ -and $_.Trim() -notmatch '^#' })
Out-R ("hosts: активных строк {0}" -f $hostsLines.Count)
foreach ($h in $hostsLines | Select-Object -First 40) { Out-R ('  ' + $h.Trim()) }

# ---------------------------------------------------------------------------
Section 'Внешний IP'
function Get-Text([string]$url) {
  try {
    $wc = New-Object System.Net.WebClient
    $wc.Headers['User-Agent'] = 'butler-diag/' + $ScriptVersion
    $wc.Encoding = [System.Text.Encoding]::UTF8
    return $wc.DownloadString($url)
  } catch { return $null }
}
$cf = Get-Text 'https://www.cloudflare.com/cdn-cgi/trace'
$cfIp = ''; $cfLoc = ''
if ($cf) { $cfIp = ([regex]::Match($cf, '(?m)^ip=(.+)$')).Groups[1].Value.Trim(); $cfLoc = ([regex]::Match($cf, '(?m)^loc=(.+)$')).Groups[1].Value.Trim() }
$ipify = (Get-Text 'https://api.ipify.org'); if ($ipify) { $ipify = $ipify.Trim() }
$ya = Get-Text 'https://ipv4-internet.yandex.net/api/v0/ip'; if ($ya) { $ya = $ya.Trim().Trim('"') }
$v6 = Get-Text 'https://api64.ipify.org'; if ($v6) { $v6 = $v6.Trim() }
Out-R ("Зарубежный сайт (Cloudflare):  {0} {1}" -f $(if ($cfIp) { $cfIp } else { 'нет ответа' }), $cfLoc)
Out-R ("Зарубежный сайт (ipify):       {0}" -f $(if ($ipify) { $ipify } else { 'нет ответа' }))
Out-R ("Российский сайт (Яндекс):      {0}" -f $(if ($ya) { $ya } else { 'нет ответа' }))
Out-R ("IPv4/IPv6 (api64.ipify):       {0}" -f $(if ($v6) { $v6 } else { 'нет ответа' }))
if ($cfLoc -eq 'RU' -and $coreRunning) {
  Add-Finding 'КРИТИЧНО' 'Даже зарубежный сайт видит российский IP — трафик идёт мимо туннеля целиком.' 'См. пункты выше про системный прокси / другие VPN / маршрут. Если их нет — пришлите отчёт.'
}
if ($v6 -and $v6 -match ':' ) {
  Add-Finding 'ВАЖНО' ("Сайты видят ваш IPv6-адрес ({0}) — IPv6 идёт мимо туннеля." -f $v6) 'Временно отключите IPv6 на сетевом адаптере и сообщите нам.'
}
$ruMode = ''
if ($cfg) { foreach ($pn in $cfg.PSObject.Properties.Name) { if ($pn -match '(?i)^(ru|split|russian)') { $ruMode += ("{0}={1} " -f $pn, $cfg.$pn) } } }
if ($ya -and $cfIp -and $ya -ne $cfIp) {
  Out-R ("Российские и зарубежные сайты видят РАЗНЫЕ IP — работает раздельная маршрутизация («Российские сайты»: {0})." -f $(if ($ruMode) { $ruMode.Trim() } else { 'см. настройки' }))
  Add-Finding 'ИНФО' 'Российские сайты идут не через тот же узел, что зарубежные. Это ожидаемо, если в Butler «Российские сайты» = «Напрямую» или «Через RU-узел».' 'Если нужно, чтобы и российские сайты шли через основной узел — Настройки → «Российские сайты» → «Через VPN».'
}

# ---------------------------------------------------------------------------
Section 'Проверка сайтов'
$tunIdx = if ($tunIf) { $tunIf.ifIndex } else { -1 }
$SiteRes = New-Object System.Collections.Generic.List[object]
foreach ($site in $Sites) {
  Out-R ''
  Out-R ("> {0}" -f $site)
  $hostLine = $hostsLines | Where-Object { $_ -match ('(?i)\s' + [regex]::Escape($site) + '(\s|$)') -or $_ -match ('(?i)\swww\.' + [regex]::Escape($site) + '(\s|$)') }
  if ($hostLine) {
    Out-R ("  hosts: {0}" -f (($hostLine | ForEach-Object { $_.Trim() }) -join ' | '))
    Add-Finding 'КРИТИЧНО' ("{0} прописан в файле hosts — адрес берётся оттуда, мимо DNS туннеля." -f $site) ("Удалите строку с {0} из C:\Windows\System32\drivers\etc\hosts (блокнот от имени администратора)." -f $site)
  }
  $res = Resolve-DnsName $site -DnsOnly -QuickTimeout
  $ips4 = @($res | Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress)
  $ips6 = @($res | Where-Object { $_.Type -eq 'AAAA' } | Select-Object -ExpandProperty IPAddress)
  Out-R ("  DNS (система): A={0} AAAA={1}" -f ($(if ($ips4) { $ips4 -join ',' } else { '—' })), ($(if ($ips6) { $ips6 -join ',' } else { '—' })))
  $row = [pscustomobject]@{ Site = $site; Dns = '—'; Route = '—'; Https = '—' }
  $SiteRes.Add($row)
  if (-not $ips4 -and -not $ips6) { Out-R '  DNS: имя не разрешилось.'; $row.Dns = 'не разрешилось'; continue }
  $fake = @($ips4 | Where-Object { Is-FakeIP $_ })
  $row.Dns = if ($fake.Count -gt 0) { 'туннель' } elseif ($hostLine) { 'hosts' } else { 'реальный IP' }
  if ($fake.Count -gt 0) {
    Out-R '  DNS отвечает адресом туннеля (198.18.x) — запросы к сайту попадают в Butler; дальше решает правило (через узел / напрямую для российских).'
  } elseif ($mode -eq 'tun' -and $tunIf) {
    Out-R '  DNS вернул реальный адрес (не 198.18.x): ответ пришёл не от туннеля (кэш, hosts, свой DNS/DoH браузера или домен в исключениях).'
  }
  foreach ($ip in @($ips4 + $ips6 | Select-Object -First 3)) {
    $r = Find-NetRoute -RemoteIPAddress $ip | Where-Object { $_.InterfaceIndex } | Select-Object -First 1
    $via = if ($r) { "[{0}] {1}" -f $r.InterfaceIndex, $r.InterfaceAlias } else { 'нет маршрута' }
    $flag = ''
    if ($r -and $tunIdx -ge 0) { if ($r.InterfaceIndex -eq $tunIdx) { $flag = 'через туннель' } else { $flag = 'МИМО туннеля' } }
    if (Is-Private $ip) { $flag += ' (частный/локальный адрес — исключён из туннеля намеренно)' }
    Out-R ("  {0} → {1} {2}" -f $ip, $via, $flag)
    if ($row.Route -eq '—' -or $row.Route -eq 'туннель') { if ($flag -like 'через*') { $row.Route = 'туннель' } elseif ($flag -like 'МИМО*') { $row.Route = 'МИМО' } elseif ($r) { $row.Route = $r.InterfaceAlias } }
    if ($flag -like 'МИМО*' -and -not (Is-Private $ip) -and $mode -eq 'tun') {
      Add-Finding 'КРИТИЧНО' ("Адрес {0} ({1}) маршрутизируется мимо туннеля через «{2}»." -f $ip, $site, $r.InterfaceAlias) 'Возможные причины: другой VPN со своими маршрутами, адрес совпадает с адресом сервера/офиса (исключён специально), статический маршрут. Пришлите отчёт.'
    }
  }
  # HTTP-проверка сайта (кто ответил и сколько заняло)
  try {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $req = [System.Net.HttpWebRequest]::Create('https://' + $site + '/')
    $req.Method = 'HEAD'; $req.Timeout = 8000; $req.AllowAutoRedirect = $false; $req.UserAgent = 'Mozilla/5.0 butler-diag'
    $resp = $req.GetResponse(); $code = [int]$resp.StatusCode; $resp.Close()
    Out-R ("  HTTPS: ответ {0} за {1} мс" -f $code, $sw.ElapsedMilliseconds); $row.Https = ("{0}, {1} мс" -f $code, $sw.ElapsedMilliseconds)
  } catch [System.Net.WebException] {
    $er = $_.Exception
    if ($er.Response) { Out-R ("  HTTPS: ответ {0} за {1} мс" -f [int]$er.Response.StatusCode, $sw.ElapsedMilliseconds); $row.Https = ("{0}, {1} мс" -f [int]$er.Response.StatusCode, $sw.ElapsedMilliseconds) }
    else { Out-R ("  HTTPS: ошибка — {0}" -f $er.Status); $row.Https = ('ошибка: ' + $er.Status) }
  } catch { Out-R ("  HTTPS: ошибка — {0}" -f $_.Exception.Message) }
}

# ---------------------------------------------------------------------------
Section 'ИТОГ'
if ($SiteRes.Count -gt 0) {
  Out-R ("{0,-30} {1,-14} {2,-14} {3}" -f 'Сайт', 'DNS', 'Маршрут', 'HTTPS')
  foreach ($x in $SiteRes) { Out-R ("{0,-30} {1,-14} {2,-14} {3}" -f $x.Site, $x.Dns, $x.Route, $x.Https) }
  Out-R ''
}
if ($Findings.Count -eq 0) {
  Out-R 'Явных причин не найдено: маршрут, прокси и DNS выглядят нормально.'
  Out-R 'Если сайт всё равно открывается «не через VPN» — пришлите этот отчёт и название сайта.'
} else {
  $order = @{ 'КРИТИЧНО' = 0; 'ВАЖНО' = 1; 'ИНФО' = 2 }
  $i = 0
  foreach ($f in ($Findings | Sort-Object { $order[$_.Level] })) {
    $i++
    Out-R ("{0}. [{1}] {2}" -f $i, $f.Level, $f.Title)
    Out-R ("   Что сделать: {0}" -f $f.Fix)
  }
}

# Сохраняем отчёт
$desk = [Environment]::GetFolderPath('Desktop'); if (-not $desk -or -not (Test-Path $desk)) { $desk = $env:TEMP }
$file = Join-Path $desk ("butler-diag-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmm'))
$txt = ($Report -join "`r`n")
$saved = $false
try { [IO.File]::WriteAllText($file, $txt, (New-Object System.Text.UTF8Encoding($true))); $saved = $true } catch {}
$copied = $false
try { Set-Clipboard -Value $txt -ErrorAction Stop; $copied = $true } catch { try { $txt | clip.exe; if ($LASTEXITCODE -eq 0) { $copied = $true } } catch {} }
Write-Host ''
if ($saved) { Write-Host ("Отчёт сохранён: {0}" -f $file) -ForegroundColor Green }
if ($copied) { Write-Host 'Отчёт скопирован в буфер обмена — просто вставьте его в чат поддержки (Ctrl+V) или пришлите файл.' -ForegroundColor Green }
