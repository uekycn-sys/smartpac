$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path "dist" | Out-Null

$targets = @(
    @{ GOOS = "windows"; GOARCH = "amd64"; Out = "dist/smartpac-windows-amd64.exe" },
    @{ GOOS = "windows"; GOARCH = "arm64"; Out = "dist/smartpac-windows-arm64.exe" },
    @{ GOOS = "darwin";  GOARCH = "amd64"; Out = "dist/smartpac-darwin-amd64" },
    @{ GOOS = "darwin";  GOARCH = "arm64"; Out = "dist/smartpac-darwin-arm64" },
    @{ GOOS = "linux";   GOARCH = "amd64"; Out = "dist/smartpac-linux-amd64" },
    @{ GOOS = "linux";   GOARCH = "arm64"; Out = "dist/smartpac-linux-arm64" }
)

foreach ($t in $targets) {
    Write-Host "Building $($t.Out)..."
    $env:CGO_ENABLED = "0"
    $env:GOOS = $t.GOOS
    $env:GOARCH = $t.GOARCH
    $ldflags = "-s -w"
    if ($t.GOOS -eq "windows") {
        $ldflags = "$ldflags -H=windowsgui"
    }
    & go build -trimpath -ldflags="$ldflags" -o $t.Out ./cmd/smartpac
    if ($LASTEXITCODE -ne 0) {
        throw "Build failed for $($t.Out)"
    }
}

Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
Write-Host "All cross-platform builds completed in ./dist/"
