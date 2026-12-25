<#
Downloads the pinned libclang (release/libclang.txt) into a new directory and
prints where the DLL is. Pass that to env.ps1 or build-product.ps1 as -LibClang.

  $clang = ./release/get-libclang.ps1 -Out "$env:RUNNER_TEMP/libclang"
#>
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Out) { throw "$Out already exists" }
& python -I -m pip install --disable-pip-version-check --require-hashes --no-deps --only-binary=:all: --target $Out -r (Join-Path $PSScriptRoot 'libclang.txt') | Out-Host
if ($LASTEXITCODE -ne 0) { throw "pip failed with code $LASTEXITCODE" }
$directory = Join-Path ([IO.Path]::GetFullPath($Out)) 'clang/native'
$dll = Join-Path $directory 'libclang.dll'
if (-not (Test-Path -LiteralPath $dll)) { throw "$dll is missing" }
$hash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash
if ($hash -ne 'b13ec96d9a036d6c6c36dd09e00415ead7acc7fcfd40e721bf33ea86b3490f9d') { throw "libclang.dll has another hash: $hash" }
$directory
