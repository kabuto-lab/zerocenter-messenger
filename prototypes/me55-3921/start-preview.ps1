$ErrorActionPreference = 'Stop'
$bundledNode = 'C:\Users\a\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe'
$previewNode = if (Test-Path -LiteralPath $bundledNode) { $bundledNode } else { (Get-Command node -ErrorAction Stop).Source }
& $previewNode (Join-Path $PSScriptRoot 'serve.cjs')
