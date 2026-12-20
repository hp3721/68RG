# Build the emulator-side serial peer privately. No system-wide Cargo changes.
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$tmp = Join-Path $root tmp
if (Test-Path -LiteralPath (Join-Path $tmp 'qemu_slot.lock')) { throw 'Wait for shared guest cleanup.' }
$env:TEMP = $tmp
$env:TMP = $tmp
$env:CARGO_HOME = Join-Path $tmp 'a14-radio-cargo'
$env:CARGO_TARGET_DIR = Join-Path $tmp 'a14-radio-target'
$env:CARGO_INCREMENTAL = '0'
$manifest = Join-Path $PSScriptRoot 'Cargo.toml'
& cargo test --locked --offline --manifest-path $manifest
if ($LASTEXITCODE -ne 0) { throw 'UART peer tests failed.' }
& cargo build --release --locked --offline --manifest-path $manifest
if ($LASTEXITCODE -ne 0) { throw 'UART peer build failed.' }
$sha = (Get-FileHash -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/gr86-radio-peer.exe')).Hash
$pin = Join-Path $tmp 'a14-home/uart-peer.sha256'
[IO.File]::WriteAllText($pin, $sha.ToLowerInvariant(), [Text.Encoding]::ASCII)
Write-Output "GR86_UART_SHA256=$sha"
