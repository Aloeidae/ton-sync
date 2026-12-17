param(
    [string]$TonUtilsRoot = "z:\ton-utils",
    [switch]$SmokeTestOnly
)

$ErrorActionPreference = "Stop"
$env:GOARCH = "amd64"

$demoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$workDir = Join-Path $demoRoot ".demo"
$binDir = Join-Path $workDir "bin"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

$tonSyncDir  = Join-Path $TonUtilsRoot "ton-sync"
$tonPagesDir = Join-Path $TonUtilsRoot "ton-pages"
$tonMeshDir  = Join-Path $TonUtilsRoot "ton-mesh"

$syncBin  = Join-Path $binDir "ton-syncd.exe"
$pagesBin = Join-Path $binDir "ton-pages.exe"
$meshBin  = Join-Path $binDir "ton-mesh.exe"

Write-Host "1. Building ton-syncd, ton-pages, and ton-mesh (GOARCH=amd64)..."
Push-Location $tonSyncDir;  go build -o $syncBin  ./cmd/ton-syncd; Pop-Location
Push-Location $tonPagesDir; go build -o $pagesBin ./cmd/ton-pages; Pop-Location
Push-Location $tonMeshDir;  go build -o $meshBin  ./cmd/ton-mesh;  Pop-Location

Write-Host "2. Auditing and packing static UI into a TON Storage Bag via ton-pages..."
$siteDir = Join-Path $demoRoot "site"
$bagDir  = Join-Path $workDir "bag"
if (Test-Path $bagDir) { Remove-Item -Recurse -Force $bagDir }
& $pagesBin audit $siteDir
& $pagesBin pack --dir $siteDir --out $bagDir --spa

Write-Host "3. Generating ton-mesh Ed25519 keys and static ACL..."
$serverKey = Join-Path $workDir "server.key"
$clientKey = Join-Path $workDir "client.key"
$aclFile   = Join-Path $workDir "static.yaml"
if (Test-Path $serverKey) { Remove-Item -Force $serverKey }
if (Test-Path $clientKey) { Remove-Item -Force $clientKey }

$serverOut = (& $meshBin keygen --out $serverKey 2>&1) -join "`n"
$clientOut = (& $meshBin keygen --out $clientKey 2>&1) -join "`n"
$serverAdnl = ([regex]::Match($serverOut, '[0-9a-f]{64}')).Value
$clientAdnl = ([regex]::Match($clientOut, '[0-9a-f]{64}')).Value
if (-not $serverAdnl -or -not $clientAdnl) {
    throw "Could not parse ADNL IDs from ton-mesh keygen.`nServer: $serverOut`nClient: $clientOut"
}

@"
allowed_peers:
  - adnl_id: $clientAdnl
    name: bob-browser-tunnel
"@ | Set-Content -Path $aclFile -Encoding UTF8

Write-Host "   Server ADNL: $serverAdnl"
Write-Host "   Client ADNL: $clientAdnl"

$procs = @()
try {
    Write-Host "4. Starting ton-syncd (WS :8765, Pin HTTP :8402)..."
    $pSync = Start-Process -FilePath $syncBin -ArgumentList @(
        "-adnl", "127.0.0.1:0",
        "-ws", "127.0.0.1:8765",
        "-http", "127.0.0.1:8402",
        "-data", (Join-Path $workDir "sync-bags"),
        "-domain", "directory.ton",
        "-collection", "relays",
        "-open=true"
    ) -PassThru -NoNewWindow
    $procs += $pSync

    Write-Host "5. Starting ton-pages preview (Bag HTTP :8080)..."
    $pPages = Start-Process -FilePath $pagesBin -ArgumentList @(
        "preview", "--bag", $bagDir, "--listen", "127.0.0.1:8080"
    ) -PassThru -NoNewWindow
    $procs += $pPages

    Write-Host "6. Starting ton-mesh PQC expose (:19443 -> :8765) and connect (:8766 -> :19443)..."
    $pExpose = Start-Process -FilePath $meshBin -ArgumentList @(
        "expose", "--target", "127.0.0.1:8765", "--listen", "127.0.0.1:19443",
        "--key", $serverKey, "--acl", $aclFile, "--pqc"
    ) -PassThru -NoNewWindow
    $procs += $pExpose

    Start-Sleep -Seconds 1
    $pConnect = Start-Process -FilePath $meshBin -ArgumentList @(
        "connect", "--remote", "127.0.0.1:19443", "--peer", $serverAdnl,
        "--listen", "127.0.0.1:8766", "--key", $clientKey, "--pqc"
    ) -PassThru -NoNewWindow
    $procs += $pConnect

    Start-Sleep -Seconds 2

    # Verify all three services are live.
    $health = Invoke-RestMethod -Uri "http://127.0.0.1:8402/_health"
    $pageResp = Invoke-WebRequest -Uri "http://127.0.0.1:8080/" -Method Head -UseBasicParsing
    $bagHeader = $pageResp.Headers["X-Ton-Bag-Id"]
    Write-Host ""
    Write-Host "=== TON TRIAD DEMO LIVE ===" -ForegroundColor Green
    Write-Host "ton-syncd health : $($health.ok) ($($health.service))"
    Write-Host "ton-pages BagID  : $bagHeader"
    Write-Host "ton-mesh tunnel  : 127.0.0.1:8766 --(X25519+ML-KEM-768)--> 127.0.0.1:19443 -> 127.0.0.1:8765"
    Write-Host ""
    Write-Host "Open both tabs side by side:"
    Write-Host "  Alice (Direct)        : http://127.0.0.1:8080/?ws=ws://127.0.0.1:8765&pin=http://127.0.0.1:8402&user=Alice"
    Write-Host "  Bob (ton-mesh PQC)    : http://127.0.0.1:8080/?ws=ws://127.0.0.1:8766&pin=http://127.0.0.1:8402&user=Bob&mesh=1"
    Write-Host ""

    if ($SmokeTestOnly) {
        # Run live WebSocket sync test across Direct (:8765) and ton-mesh PQC tunnel (:8766).
        $sdkTest = Join-Path $demoRoot "smoke-verify.mjs"
        node $sdkTest
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        Write-Host "Press Ctrl+C to stop all demo processes..."
        while ($true) { Start-Sleep -Seconds 1 }
    }
} finally {
    foreach ($p in $procs) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
