<#
HC09 isolated native experiment. No browsers, firewall, routes, VPN or capture
drivers are started/modified. Default is SHORT fixture validation, not evidence
of a 15-minute idle. Full runs need an explicitly reserved quiet measurement phase.
#>
[CmdletBinding()]
param(
    [ValidateSet('Build','Short','Full')][string]$Stage = 'Short',
    [string]$EvidenceRoot,
    [string]$NginxExe,
    [string]$TestExecutable,
    [switch]$SkipBuild,
    [switch]$QuietPhaseApproved,
    [switch]$CaptureBarrier,
    # 'browser-tls' measures the pinned browser profile. -Nasm/-LibClang: directories,
    # only when build/env.ps1 cannot find the tools itself.
    [string]$Nasm,
    [string]$LibClang,
    [ValidateSet('https-transport','browser-tls')][string]$Features = 'https-transport',
    # Repeat the same stage in run-1, run-2, ... and compare the traffic shapes.
    [ValidateRange(1,10)][int]$Repeat = 1,
    [ValidateSet('wss','legacy')][string[]]$Modes = @('wss','legacy')
)
$ErrorActionPreference = 'Stop'
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
if ($Stage -eq 'Full' -and -not $QuietPhaseApproved) { throw 'Reserve a period without builds, then supply -QuietPhaseApproved. Full runs take over 30 minutes.' }
if (-not $EvidenceRoot) { $EvidenceRoot = Join-Path $project ('target/https-camouflage-validation/HC09/finish-' + (Get-Date -Format 'yyyyMMdd') + '/' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff')) }
$EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
if (Test-Path -LiteralPath $EvidenceRoot) { throw "Evidence directory already exists; preserve previous runs: $EvidenceRoot" }
[IO.Directory]::CreateDirectory($EvidenceRoot) | Out-Null
if (-not $NginxExe) { $NginxExe = Join-Path $project 'target/https-camouflage-validation/tools/nginx-1.31.8/nginx.exe' }
if ($Stage -ne 'Build' -and -not (Test-Path -LiteralPath $NginxExe -PathType Leaf)) { throw 'Native nginx executable is required.' }
$oldJobs = $env:CARGO_BUILD_JOBS
$oldIncremental = $env:CARGO_INCREMENTAL
$oldLocation = Get-Location
function Save-Json($Path, $Value) { $Value | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $Path -Encoding utf8 }
function Source-Manifest {
    # Explicit source roots exclude profiles, certificates, user data and keys.
    $relative = @('Cargo.toml','Cargo.lock','build.rs') + @(git ls-files --cached --others --exclude-standard -- src vendor tests ops/https)
    @($relative | Sort-Object -Unique | ForEach-Object {
        $path = Join-Path $project $_
        if (Test-Path -LiteralPath $path -PathType Leaf) { @{ path = $_.Replace('\','/'); sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(); bytes = (Get-Item -LiteralPath $path).Length } }
    })
}
function Run-Native([string]$Name, [string[]]$Arguments, [bool]$Barrier) {
    $directory = Join-Path $RunRoot $Name
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $TestExecutable
    $info.WorkingDirectory = $project
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $info.Environment['ME55_NGINX_EXE'] = $NginxExe
    $info.Environment['ME55_MEASUREMENT_DIR'] = $directory
    $info.Environment.Remove('ME55_MEASUREMENT_BARRIER') | Out-Null
    if ($Barrier) { $info.Environment['ME55_MEASUREMENT_BARRIER'] = '1' }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $info
    $stdout = [IO.File]::Create((Join-Path $directory 'stdout.log'))
    $stderr = [IO.File]::Create((Join-Path $directory 'stderr.log'))
    $samples = [IO.StreamWriter]::new((Join-Path $directory 'process-samples.jsonl'), $false, [Text.UTF8Encoding]::new($false))
    $startedUtc = [DateTime]::UtcNow
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Save-Json (Join-Path $directory 'command.json') @{ executable = $TestExecutable; arguments = $Arguments; environment = @{ ME55_NGINX_EXE = $NginxExe; ME55_MEASUREMENT_DIR = $directory; ME55_MEASUREMENT_BARRIER = $Barrier }; started_utc = $startedUtc.ToString('o') }
    try {
        if (-not $process.Start()) { throw 'Native test process did not start.' }
        $outCopy = $process.StandardOutput.BaseStream.CopyToAsync($stdout)
        $errCopy = $process.StandardError.BaseStream.CopyToAsync($stderr)
        $lastProgress = -30
        while (-not $process.HasExited) {
            $phase = 'startup'
            $progressFile = Join-Path $directory 'progress.json'
            if (Test-Path -LiteralPath $progressFile) { try { $phase = (Get-Content -LiteralPath $progressFile -Raw | ConvertFrom-Json).phase } catch { $phase = 'phase-transition' } }
            $targets = @(@{ kind = 'native_fixture'; id = $process.Id })
            $readyFile = Join-Path $directory 'lab-ready.json'
            if (Test-Path -LiteralPath $readyFile) {
                try {
                    $ready = Get-Content -LiteralPath $readyFile -Raw | ConvertFrom-Json
                    if ($ready.nginx_pid) { $targets += @{ kind = 'nginx_primary'; id = $ready.nginx_pid } }
                } catch { }
            }
            foreach ($target in $targets) {
                try {
                    $observed = Get-Process -Id $target.id -ErrorAction Stop
                    $observed.Refresh()
                    $sample = @{ elapsed_ms = $clock.ElapsedMilliseconds; utc = [DateTime]::UtcNow.ToString('o'); phase = $phase; kind = $target.kind; pid = $target.id; working_set_bytes = $observed.WorkingSet64; private_bytes = $observed.PrivateMemorySize64; peak_working_set_bytes = $observed.PeakWorkingSet64; handle_count = $observed.HandleCount; os_threads = $observed.Threads.Count; cpu_seconds = $observed.TotalProcessorTime.TotalSeconds }
                    $samples.WriteLine(($sample | ConvertTo-Json -Compress))
                } catch { # A process may exit between HasExited and sampling.
                    $samples.WriteLine((@{ elapsed_ms = $clock.ElapsedMilliseconds; phase = $phase; kind = $target.kind; sample_unavailable = $true } | ConvertTo-Json -Compress))
                }
            }
            $samples.Flush()
            if ($clock.Elapsed.TotalSeconds - $lastProgress -ge 30) {
                Write-Host ("{0}: phase={1}, elapsed={2:n0}s, pid={3}" -f $Name, $phase, $clock.Elapsed.TotalSeconds, $process.Id)
                if ($Barrier -and (Test-Path -LiteralPath $readyFile) -and -not (Test-Path -LiteralPath (Join-Path $directory 'capture-release'))) { Write-Host "Capture barrier ready: $readyFile . Release with an empty capture-release file within 60 seconds." }
                $lastProgress = $clock.Elapsed.TotalSeconds
            }
            if ($clock.Elapsed.TotalMinutes -gt 35) { $process.Kill($true); throw "Bounded fixture deadline exceeded for $Name; partial evidence retained." }
            Start-Sleep -Milliseconds 1000
        }
        $process.WaitForExit()
        [Threading.Tasks.Task]::WaitAll(@($outCopy,$errCopy))
        $exitCode = $process.ExitCode
        Set-Content -LiteralPath (Join-Path $directory 'exit-code.txt') -Value $exitCode -Encoding ascii
        Save-Json (Join-Path $directory 'run.json') @{ exit_code = $exitCode; elapsed_ms = $clock.ElapsedMilliseconds; started_utc = $startedUtc.ToString('o'); ended_utc = [DateTime]::UtcNow.ToString('o'); test_pid = $process.Id; rss_scope = 'Native fixture contains two application nodes plus bounded proxy instrumentation. nginx sampled separately. OS threads are not Tokio task counts.' }
        if ($exitCode -ne 0) { throw "$Name failed with exit $exitCode; logs retained at $directory" }
    } finally {
        if ($process.Id -and -not $process.HasExited) { $process.Kill($true); $process.WaitForExit() }
        $samples.Dispose(); $stdout.Dispose(); $stderr.Dispose(); $process.Dispose()
    }
}
try {
    Set-Location -LiteralPath $project
    if (-not $SkipBuild) { . (Join-Path $project 'vendor/libp2p-websocket/build/env.ps1') -Nasm $Nasm -LibClang $LibClang -CompilerOnly:($Features -ne 'browser-tls') }
    $env:CARGO_BUILD_JOBS = '2'
    $env:CARGO_INCREMENTAL = '0'
    $sourceBefore = Source-Manifest
    Save-Json (Join-Path $EvidenceRoot 'source-before.json') $sourceBefore
    $versions = @{ rustc = (& rustc --version --verbose | Out-String).Trim(); cargo = (& cargo --version | Out-String).Trim(); powershell = $PSVersionTable.PSVersion.ToString(); os = [Environment]::OSVersion.VersionString; logical_processors = [Environment]::ProcessorCount; git_head = (& git rev-parse HEAD | Out-String).Trim(); stage = $Stage; features = $Features; repeat = $Repeat; modes = $Modes; build_jobs = 2; incremental = 0; capture_scope = 'loopback synthetic only; no packet-to-record equivalence'; packet_capture_status = 'external; Windows pktmon loopback probe produced zero packets'; browser_reference = 'NOT_TESTED' }
    if (Test-Path -LiteralPath $NginxExe) {
        $versions.nginx_sha256 = (Get-FileHash -LiteralPath $NginxExe -Algorithm SHA256).Hash.ToLowerInvariant()
        # nginx -V writes to stderr; do not treat that as a terminating error.
        $versions.nginx_version = (& cmd /c "`"$NginxExe`" -V 2>&1" | Out-String).Trim()
    }
    Save-Json (Join-Path $EvidenceRoot 'environment.json') $versions
    if (-not $SkipBuild) {
        $buildArguments = @('test','--locked','--offline','--features',$Features,'--test','https_measurements','--no-run','--message-format=json')
        Save-Json (Join-Path $EvidenceRoot 'build-command.json') @{ executable = 'cargo'; arguments = $buildArguments }
        # Cargo progress goes to stderr; keep Stop for our throws but not for native stderr.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & cargo @buildArguments 2>&1 | Tee-Object -FilePath (Join-Path $EvidenceRoot 'build.log') | Out-Null
        $buildExit = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        Set-Content -LiteralPath (Join-Path $EvidenceRoot 'build.exit') -Value $buildExit -Encoding ascii
        if ($buildExit -ne 0) { throw "Cargo build failed ($buildExit); evidence retained." }
        $artifacts = @(Get-Content -LiteralPath (Join-Path $EvidenceRoot 'build.log') | ForEach-Object { try { $item = $_ | ConvertFrom-Json -ErrorAction Stop; if ($item.reason -eq 'compiler-artifact' -and $item.target.name -eq 'https_measurements' -and $item.executable) { $item.executable } } catch { } })
        if ($artifacts.Count -ne 1) { throw 'Expected exactly one measured integration executable from cargo JSON.' }
        $TestExecutable = $artifacts[0]
    }
    if (-not $TestExecutable -or -not (Test-Path -LiteralPath $TestExecutable -PathType Leaf)) { throw 'Supply the exact previously built native executable for -SkipBuild.' }
    $TestExecutable = [IO.Path]::GetFullPath($TestExecutable)
    Save-Json (Join-Path $EvidenceRoot 'executable.json') @{ path = $TestExecutable; sha256 = (Get-FileHash -LiteralPath $TestExecutable -Algorithm SHA256).Hash.ToLowerInvariant(); reused_build = [bool]$SkipBuild }
    $RunRoot = $EvidenceRoot
    Run-Native 'parser-and-bounds' @('--nocapture','--test-threads=1') $false
    if ($Stage -ne 'Build') { foreach ($round in 1..$Repeat) {
        if ($Repeat -gt 1) { $RunRoot = Join-Path $EvidenceRoot "run-$round"; [IO.Directory]::CreateDirectory($RunRoot) | Out-Null }
        foreach ($mode in $Modes) {
            $name = if ($Stage -eq 'Full') { "measure_${mode}_cold30_dm100_idle900" } else { "smoke_${mode}_measurement_fixture" }
            Run-Native $name @($name,'--exact','--ignored','--nocapture','--test-threads=1') ([bool]$CaptureBarrier -and $mode -eq 'wss')
        }
        Run-Native 'tls443_filter_rejects_raw_accepts_committed_wss_dm' @('tls443_filter_rejects_raw_accepts_committed_wss_dm','--exact','--ignored','--nocapture','--test-threads=1') $false
    } }
    $sourceAfter = Source-Manifest
    Save-Json (Join-Path $EvidenceRoot 'source-after.json') $sourceAfter
    $beforeCanonical = $sourceBefore | ConvertTo-Json -Depth 4 -Compress
    $afterCanonical = $sourceAfter | ConvertTo-Json -Depth 4 -Compress
    $stable = $beforeCanonical -ceq $afterCanonical
    Save-Json (Join-Path $EvidenceRoot 'source-stability.json') @{ unchanged = $stable; claim = 'Only unchanged inputs qualify for a comparable full run.' }
    if (-not $stable) { throw 'Sources changed during the run; preserve evidence but do not label a stable baseline.' }
    Write-Host "Completed requested stage $Stage. Evidence: $EvidenceRoot"
    if ($Stage -ne 'Build') {
        $python = Get-Command python, py -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $python) { Write-Warning 'Python not found; run summarize-measurements.py yourself.'; return }
        # Exit 2 only says "not a qualifying Full run"; the report is written anyway.
        $runs = if ($Repeat -gt 1) { 1..$Repeat | ForEach-Object { Join-Path $EvidenceRoot "run-$_" } } else { $EvidenceRoot }
        foreach ($run in $runs) {
            if ($run -ne $EvidenceRoot) { Copy-Item -LiteralPath (Join-Path $EvidenceRoot 'source-stability.json') -Destination $run }
            & $python.Source (Join-Path $PSScriptRoot 'summarize-measurements.py') $run
            if ($LASTEXITCODE -notin 0, 2) { throw "Summary failed for $run" }
        }
        if ($Repeat -gt 1) { & $python.Source (Join-Path $PSScriptRoot 'summarize-measurements.py') --compare @runs --output (Join-Path $EvidenceRoot 'repeatability.md') }
        $global:LASTEXITCODE = 0
    }
} finally {
    $env:CARGO_BUILD_JOBS = $oldJobs
    $env:CARGO_INCREMENTAL = $oldIncremental
    Set-Location -LiteralPath $oldLocation
}
