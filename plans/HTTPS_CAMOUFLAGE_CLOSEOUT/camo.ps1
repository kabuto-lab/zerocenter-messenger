<#
  Запуск потоков доводки маскировки. Порядок и пояснения: 00_PLAN.md
    camo.ps1 prepare [-BackupDir D:\backup]
    camo.ps1 wave 1 | merge 1 | wave 2 | ... | merge 4
    camo.ps1 run C2
    camo.ps1 status
  Ничего не отправляет в сеть и не удаляет.
#>
param(
    [Parameter(Position = 0)][ValidateSet('prepare','wave','run','merge','status','child')][string]$Command = 'status',
    [Parameter(Position = 1)][string]$Target = '',
    [ValidateSet('claude','codex')][string]$Agent = 'claude',
    [string]$BackupDir = '',
    [int]$MinFreeGBPerStage = 8,
    [switch]$SkipCheck
)

$ErrorActionPreference = 'Stop'
$Pkg    = 'plans/HTTPS_CAMOUFLAGE_CLOSEOUT'
$Stages = [ordered]@{
    C1 = 'C1_DISCOVERY.md';      C2 = 'C2_TLS_FINGERPRINT.md'; C3 = 'C3_EDGE.md'
    C4 = 'C4_ANDROID_UI.md';     C5 = 'C5_TRAFFIC_SHAPE.md'
    C6 = 'C6_INTEGRATION_REVIEW.md'
    C7 = 'C7_LIVE_ROLLOUT.md'
}
$Waves = @{ '1' = @('C1','C2','C3'); '2' = @('C4','C5'); '3' = @('C6'); '4' = @('C7') }
$Integration = 'camo/integration'

# Одинаковое поведение git во всех копиях: без подмены концов строк, длинные пути.
$env:GIT_CONFIG_COUNT   = '3'
$env:GIT_CONFIG_KEY_0   = 'core.autocrlf';  $env:GIT_CONFIG_VALUE_0 = 'false'
$env:GIT_CONFIG_KEY_1   = 'core.longpaths'; $env:GIT_CONFIG_VALUE_1 = 'true'
# Диск E: мог быть перенесён с другого компьютера: доверяем только этой папке проекта.
$env:GIT_CONFIG_KEY_2   = 'safe.directory'; $env:GIT_CONFIG_VALUE_2 = ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))).TrimEnd('\','/') -replace '\\','/'

function InvokeGit {
    param([string]$Dir, [string[]]$GitArgs, [switch]$AllowFail)
    # PowerShell 5.1 считает stderr git ошибкой, поэтому решает только код выхода.
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $out = & git -C $Dir @GitArgs 2>&1 | ForEach-Object { "$_" } ; $code = $LASTEXITCODE }
    finally { $ErrorActionPreference = $old }
    $script:GitCode = $code
    if ($code -ne 0 -and -not $AllowFail) { throw "git $($GitArgs -join ' ') -> код $code`n$($out -join "`n")" }
    return $out
}
function HasBranch([string]$Name) {
    $null = InvokeGit $Root @('show-ref','--verify','--quiet',"refs/heads/$Name") -AllowFail
    return ($script:GitCode -eq 0)
}
function StageDir([string]$Id) { Join-Path $WorkRoot $Id }
function IntDir { Join-Path $WorkRoot 'integration' }
function FreeGB {
    $root = [IO.Path]::GetPathRoot($WorkRoot)
    return [math]::Round(([IO.DriveInfo]::new($root)).AvailableFreeSpace / 1GB, 1)
}
function ReportStatus([string]$Dir, [string]$Id) {
    $f = Join-Path $Dir "$Pkg/reports/$Id.md"
    if (-not (Test-Path -LiteralPath $f)) { return 'НЕТ ОТЧЁТА' }
    $line = Get-Content -LiteralPath $f -TotalCount 1 -Encoding UTF8
    if ("$line" -match '^STATUS:\s*(DONE|PARTIAL|BLOCKED)\s*$') { return $Matches[1] }
    return 'ОТЧЁТ БЕЗ СТАТУСА'
}
function CopyIcons([string]$Dest) {
    # icons/*.png исключены из git, но нужны для сборки приложения.
    Get-ChildItem -LiteralPath (Join-Path $Root 'icons') -Filter '*.png' -File | ForEach-Object {
        $to = Join-Path (Join-Path $Dest 'icons') $_.Name
        if (-not (Test-Path -LiteralPath $to)) { Copy-Item -LiteralPath $_.FullName -Destination $to }
    }
}
function AssertWave([string]$N) {
    if (-not $Waves.ContainsKey($N)) { throw 'Укажите номер волны: 1, 2, 3 или 4.' }
}
function AssertPrepared {
    if (-not (HasBranch $Integration) -or -not (Test-Path -LiteralPath (IntDir))) { throw 'Сначала выполните: camo.ps1 prepare' }
}
function IsMerged([string]$Id) {
    if (-not (HasBranch "camo/$Id")) { return $false }
    if ((ReportStatus (IntDir) $Id) -notin @('DONE','PARTIAL')) { return $false }
    $null = InvokeGit $Root @('merge-base','--is-ancestor',"camo/$Id",$Integration) -AllowFail
    return ($script:GitCode -eq 0)
}
function WaveOf([string]$Id) { foreach ($k in $Waves.Keys) { if ($Waves[$k] -contains $Id) { return [int]$k } } }
function AssertPreviousMerged([int]$N) {
    for ($i = 1; $i -lt $N; $i++) {
        foreach ($id in $Waves["$i"]) { if (-not (IsMerged $id)) { throw "Волна $N ждёт: $id ещё не сведён. Выполните camo.ps1 merge $i" } }
    }
}
function OpenStage([string]$Id) {
    $dir = StageDir $Id
    if (-not (Test-Path -LiteralPath $dir)) {
        if (HasBranch "camo/$Id") { $null = InvokeGit $Root @('worktree','add',$dir,"camo/$Id") }
        else { $null = InvokeGit $Root @('worktree','add','-b',"camo/$Id",$dir,$Integration) }
    }
    CopyIcons $dir
    $exe = (Get-Process -Id $PID).Path
    $a = @('-NoExit','-ExecutionPolicy','Bypass','-File',"`"$PSCommandPath`"",'child',$Id,'-Agent',$Agent)
    Start-Process -FilePath $exe -ArgumentList $a -WorkingDirectory $dir
    Write-Host "Открыто окно $Id -> $dir"
}

# Корень основной копии, даже если скрипт запущен из рабочей копии потока.
$here = $PSScriptRoot
$common = (InvokeGit $here @('rev-parse','--path-format=absolute','--git-common-dir') | Select-Object -Last 1)
$Root = Split-Path -Parent ([IO.Path]::GetFullPath($common))
$WorkRoot = Join-Path (Split-Path -Parent $Root) ((Split-Path -Leaf $Root) + '-camo')

switch ($Command) {

'prepare' {
    if (HasBranch $Integration) { Write-Host 'Уже подготовлено.'; break }
    $branch = InvokeGit $Root @('branch','--show-current') | Select-Object -Last 1
    if (-not $branch) { throw 'Основная папка не на ветке. Переключите её на ветку с работой.' }
    $paths = @('src/core/node.rs','src/core/seed_recovery.rs','src/network/bootstrap.rs',
               'plans/HTTPS_CAMOUFLAGE_FINISH/STATUS.md', $Pkg)
    $null = InvokeGit $Root (@('add','--') + $paths)
    $null = InvokeGit $Root (@('diff','--cached','--quiet','--') + $paths) -AllowFail
    if ($script:GitCode -eq 1) {
        $null = InvokeGit $Root (@('commit','-m','wip: HTTPS fixes 2026-12-06 and camouflage closeout plan','--') + $paths)
        Write-Host "Сделан локальный коммит в ветке $branch."
    }
    $left = @(InvokeGit $Root @('status','--porcelain','--','src','tests','vendor','ops','dist','gen/android','Cargo.toml','Cargo.lock') | Where-Object { $_ })
    if ($left.Count) {
        Write-Warning 'Эти изменения не вошли в коммит, потоки их не увидят:'
        $left | ForEach-Object { Write-Host "  $_" }
        throw 'Закоммитьте нужное сами и повторите prepare.'
    }
    if ($BackupDir) {
        $null = New-Item -ItemType Directory -Force -Path $BackupDir
        $bundle = Join-Path $BackupDir ("ME55-{0}.bundle" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $null = InvokeGit $Root @('bundle','create',$bundle,'--all')
        Write-Host "Резервная копия истории: $bundle"
    }
    $null = New-Item -ItemType Directory -Force -Path $WorkRoot
    $null = InvokeGit $Root @('worktree','add','-b',$Integration,(IntDir),'HEAD')
    CopyIcons (IntDir)
    Write-Host "Готово. Свободно на диске: $(FreeGB) ГБ. Дальше: camo.ps1 wave 1"
}

'wave' {
    AssertWave $Target; AssertPrepared; AssertPreviousMerged ([int]$Target)
    if (-not (Get-Command $Agent -ErrorAction SilentlyContinue)) { throw "Команда $Agent не найдена. Установите её или укажите -Agent." }
    $need = $MinFreeGBPerStage * $Waves[$Target].Count
    if ((FreeGB) -lt $need) { throw "Свободно $(FreeGB) ГБ, нужно не меньше $need. Освободите место или запускайте потоки по одному: camo.ps1 run C1" }
    foreach ($id in $Waves[$Target]) { OpenStage $id }
}

'run' {
    $id = $Target.ToUpper()
    if (-not $Stages.Contains($id)) { throw 'Укажите поток: C1 ... C7.' }
    AssertPrepared; AssertPreviousMerged (WaveOf $id)
    if (-not (Get-Command $Agent -ErrorAction SilentlyContinue)) { throw "Команда $Agent не найдена." }
    if ((FreeGB) -lt $MinFreeGBPerStage) { throw "Свободно $(FreeGB) ГБ, нужно не меньше $MinFreeGBPerStage." }
    OpenStage $id
}

'child' {
    $id = $Target.ToUpper()
    if (-not $Stages.Contains($id)) { throw 'Неизвестный поток.' }
    Set-Location -LiteralPath (StageDir $id)
    $Host.UI.RawUI.WindowTitle = "ME55 $id"
    $env:CARGO_INCREMENTAL = '0'; $env:CARGO_PROFILE_DEV_DEBUG = '0'; $env:CARGO_PROFILE_TEST_DEBUG = '0'
    $env:CARGO_TARGET_DIR = Join-Path (StageDir $id) 'target'
    # Без двойных кавычек: PowerShell 5.1 портит их при передаче программе.
    $prompt = "You are executing stage $id of the ME55 HTTPS camouflage closeout. " +
              "Read completely: $Pkg/00_PLAN.md, $Pkg/01_RULES.md, $Pkg/stages/$($Stages[$id]). " +
              "If $Pkg/reports/$id.md or commits on this branch already exist, continue from there. " +
              "Then carry out the stage to the end, write $Pkg/reports/$id.md and commit. Talk to the owner in Russian."
    if ($Agent -eq 'claude') { & claude --permission-mode acceptEdits $prompt } else { & codex $prompt }
    Write-Host ''
    Write-Host "$id : $(ReportStatus (StageDir $id) $id). Проверка всех потоков: camo.ps1 status"
}

'merge' {
    AssertWave $Target; AssertPrepared; AssertPreviousMerged ([int]$Target)
    $int = IntDir
    if (@(InvokeGit $int @('status','--porcelain') | Where-Object { $_ }).Count) { throw "В $int есть незакоммиченные изменения." }
    foreach ($id in $Waves[$Target]) {
        $dir = StageDir $id
        if (-not (Test-Path -LiteralPath $dir)) { throw "$id ещё не запускался." }
        $st = ReportStatus $dir $id
        if ($st -notin @('DONE','PARTIAL')) { throw "$id : $st. Сводить рано." }
        if (@(InvokeGit $dir @('status','--porcelain') | Where-Object { $_ }).Count) { throw "$id : есть незакоммиченные изменения в $dir" }
        if ($st -eq 'PARTIAL') { Write-Warning "$id сделан частично: прочитайте $dir\$Pkg\reports\$id.md" }
    }
    foreach ($id in $Waves[$Target]) {
        if (IsMerged $id) { Write-Host "$id уже сведён."; continue }
        $out = InvokeGit $int @('merge','--no-ff','-m',"merge camo $id","camo/$id") -AllowFail
        if ($script:GitCode -ne 0) {
            $null = InvokeGit $int @('merge','--abort') -AllowFail
            throw "$id не сводится автоматически, сведение отменено, ничего не потеряно.`n$($out -join "`n")"
        }
        Write-Host "$id сведён."
    }
    if (-not $SkipCheck) {
        Write-Host 'Проверяю, что сведённый код компилируется...'
        $env:CARGO_INCREMENTAL = '0'; $env:CARGO_PROFILE_DEV_DEBUG = '0'; $env:CARGO_PROFILE_TEST_DEBUG = '0'
        $env:CARGO_TARGET_DIR = Join-Path $int 'target'
        Push-Location $int
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try { & cargo check --locked --tests --features https-transport,webbridge; $code = $LASTEXITCODE }
        finally { $ErrorActionPreference = $old; Pop-Location }
        if ($code -ne 0) { throw "Сведено, но код не компилируется. Не запускайте следующую волну: покажите этот вывод агенту в папке $int" }
    }
    $next = [int]$Target + 1
    if ($next -le 4) { Write-Host "Готово. Дальше: camo.ps1 wave $next" }
    else { Write-Host "Все волны сведены в ветку $Integration (папка $int). Основная папка не менялась." }
}

'status' {
    Write-Host "Свободно на диске: $(FreeGB) ГБ"
    foreach ($id in $Stages.Keys) {
        $dir = StageDir $id
        if (-not (Test-Path -LiteralPath $dir)) { $s = 'не запускался' }
        elseif (IsMerged $id) { $s = "$(ReportStatus $dir $id), сведён" }
        else { $s = ReportStatus $dir $id }
        Write-Host ("  волна {0}  {1}  {2}" -f (WaveOf $id), $id, $s)
    }
}
}
