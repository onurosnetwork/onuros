# Windows PowerShell 2-Node Devnet Runner for Onuros Wormhole Chain
param(
    [int]$AssembleInterval = 5,
    [int]$MaxBlockTxs = 5000
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Bin = Join-Path $ScriptDir "target\release\wormhole-daemon.exe"
$DevnetDir = Join-Path $env:TEMP "wormhole-devnet"

if (!(Test-Path $DevnetDir)) {
    New-Item -ItemType Directory -Path $DevnetDir -Force | Out-Null
}

if (!(Test-Path $Bin)) {
    Write-Host "Building wormhole-daemon release binary..." -ForegroundColor Cyan
    Push-Location $ScriptDir
    cargo build --release -p wormhole-daemon
    Pop-Location
}

Write-Host "================================================================================" -ForegroundColor Cyan
Write-Host "          STARTING ONUROS WORMHOLE 2-NODE LOCAL DEVNET (TCP P2P)" -ForegroundColor Green
Write-Host "================================================================================" -ForegroundColor Cyan
Write-Host "  Node 1 (Miner / Seed):   RPC http://127.0.0.1:8545 | P2P 127.0.0.1:9000"
Write-Host "  Node 2 (Follower / Peer): RPC http://127.0.0.1:8546 | P2P 127.0.0.1:9001"
Write-Host "  Block Interval:          $AssembleInterval seconds"
Write-Host "  Max Transactions / Block: $MaxBlockTxs"
Write-Host "  Data Directory:          $DevnetDir"
Write-Host "================================================================================" -ForegroundColor Cyan

# Clean old devnet databases
Remove-Item -Path (Join-Path $DevnetDir "node1.redb") -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $DevnetDir "node2.redb") -ErrorAction SilentlyContinue

# Start Node 1 (Miner)
$node1Log = Join-Path $DevnetDir "node1.log"
$p1 = Start-Process -FilePath $Bin -ArgumentList @(
    "--rpc-port", "8545",
    "--p2p-port", "9000",
    "--bind", "127.0.0.1",
    "--db", (Join-Path $DevnetDir "node1.redb"),
    "--assemble-interval", $AssembleInterval,
    "--max-block-txs", $MaxBlockTxs,
    "--mine"
) -RedirectStandardOutput $node1Log -RedirectStandardError (Join-Path $DevnetDir "node1_err.log") -PassThru

Write-Host "✓ Node 1 started (PID: $($p1.Id))" -ForegroundColor Green

# Start Node 2 (Follower connecting to Node 1)
$node2Log = Join-Path $DevnetDir "node2.log"
$p2 = Start-Process -FilePath $Bin -ArgumentList @(
    "--rpc-port", "8546",
    "--p2p-port", "9001",
    "--bind", "127.0.0.1",
    "--db", (Join-Path $DevnetDir "node2.redb"),
    "--peer", "127.0.0.1:9000"
) -RedirectStandardOutput $node2Log -RedirectStandardError (Join-Path $DevnetDir "node2_err.log") -PassThru

Write-Host "✓ Node 2 started (PID: $($p2.Id))" -ForegroundColor Green
Write-Host ""
Write-Host "Streaming live node sync status (Press Ctrl+C to stop)..." -ForegroundColor Yellow
Write-Host "--------------------------------------------------------------------------------"

try {
    while ($true) {
        Start-Sleep -Seconds 2
        $h1 = 0
        $h2 = 0
        try {
            $tip1 = Invoke-RestMethod -Uri "http://127.0.0.1:8545/v1/chain/tip" -TimeoutSec 2
            $h1 = $tip1.height
        } catch {}

        try {
            $tip2 = Invoke-RestMethod -Uri "http://127.0.0.1:8546/v1/chain/tip" -TimeoutSec 2
            $h2 = $tip2.height
        } catch {}

        $now = Get-Date -Format "HH:mm:ss"
        $status = if ($h1 -eq $h2) { "[In-Sync]" } else { "[Syncing...]" }
        Write-Host "[$now] Node 1 Height: $h1 | Node 2 Height: $h2  $status" -ForegroundColor Cyan
    }
} finally {
    Write-Host "`nStopping Wormhole devnet nodes..." -ForegroundColor Yellow
    if ($p1 -and !$p1.HasExited) { Stop-Process -Id $p1.Id -Force -ErrorAction SilentlyContinue }
    if ($p2 -and !$p2.HasExited) { Stop-Process -Id $p2.Id -Force -ErrorAction SilentlyContinue }
    Write-Host "✓ Devnet nodes stopped cleanly." -ForegroundColor Green
}
