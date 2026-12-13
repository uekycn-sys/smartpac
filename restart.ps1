param(
    [string]$ExePath = "",
    [string]$ConfigPath = "",
    [switch]$Build,
    [switch]$OpenDashboard
)

$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot

function Resolve-SmartPACExe {
    param(
        [string]$ExplicitExe,
        [string]$RunningExe
    )

    if ($ExplicitExe) {
        if (-not (Test-Path $ExplicitExe)) {
            throw "Executable not found: $ExplicitExe"
        }
        return (Resolve-Path $ExplicitExe).Path
    }

    if ($RunningExe -and (Test-Path $RunningExe)) {
        return $RunningExe
    }

    $candidates = @()
    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        $candidates += (Join-Path $RepoRoot "dist\smartpac-windows-arm64.exe")
        $candidates += (Join-Path $RepoRoot "dist\smartpac-windows-amd64.exe")
    } else {
        $candidates += (Join-Path $RepoRoot "dist\smartpac-windows-amd64.exe")
    }
    $candidates += (Join-Path $RepoRoot "smartpac.exe")

    foreach ($c in $candidates) {
        if (Test-Path $c) {
            return $c
        }
    }

    return ""
}

function Get-HealthURL {
    param([string]$CfgFile)

    $listenAddr = "127.0.0.1:1180"
    if ($CfgFile -and (Test-Path $CfgFile)) {
        try {
            $cfg = Get-Content -Path $CfgFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($cfg.proxyListen) {
                $listenAddr = [string]$cfg.proxyListen
            } elseif ($cfg.pacListen) {
                $listenAddr = [string]$cfg.pacListen
            } elseif ($cfg.pac_listen) {
                $listenAddr = [string]$cfg.pac_listen
            }
        } catch {
            # Ignore parse errors and fall back to default listen address
        }
    }

    if ($listenAddr -match '^(0\.0\.0\.0|::|\[::\]):(\d+)$') {
        $listenAddr = "127.0.0.1:$($Matches[2])"
    } elseif ($listenAddr -match '^:(\d+)$') {
        $listenAddr = "127.0.0.1:$($Matches[1])"
    }

    return "http://$listenAddr/api/state"
}

function Test-ServiceReady {
    param([string]$Url)

    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = "GET"
        $req.Timeout = 500
        $req.Proxy = $null
        $resp = $req.GetResponse()
        try {
            return ($resp.StatusCode -eq [System.Net.HttpStatusCode]::OK)
        } finally {
            $resp.Close()
        }
    } catch {
        return $false
    }
}

# 1. Stop any running smartpac process(es) first (so rebuilds can overwrite the binary if -Build is set)
$runningProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessName -like "smartpac*"
})

$previousExe = ""
if ($runningProcs.Count -gt 0) {
    $firstWithPath = $runningProcs | Where-Object { $_.Path } | Select-Object -First 1
    if ($firstWithPath) {
        $previousExe = $firstWithPath.Path
    }
    $pids = ($runningProcs | ForEach-Object { $_.Id }) -join ", "
    Write-Host "Stopping running smartpac process(es): $pids..."
    $runningProcs | Stop-Process -Force
    foreach ($p in $runningProcs) {
        try {
            $p.WaitForExit(5000) | Out-Null
        } catch {
            # Process already exited
        }
    }
    Start-Sleep -Milliseconds 300
} else {
    Write-Host "No running smartpac process found; starting fresh..."
}

# 2. Optional rebuild
if ($Build) {
    $buildScript = Join-Path $RepoRoot "build.ps1"
    if (-not (Test-Path $buildScript)) {
        throw "build.ps1 not found at $buildScript"
    }
    Write-Host "Rebuilding smartpac..."
    & $buildScript
}

# 3. Resolve executable and config
$targetExe = Resolve-SmartPACExe -ExplicitExe $ExePath -RunningExe $previousExe
if (-not $targetExe) {
    throw "Could not find smartpac binary. Run .\build.ps1 first or pass -Build."
}

$targetConfig = $ConfigPath
if (-not $targetConfig) {
    $defaultCfg = Join-Path $RepoRoot "config.json"
    if (Test-Path $defaultCfg) {
        $targetConfig = $defaultCfg
    }
}

$argList = @()
if (-not $OpenDashboard) {
    $argList += "-silent"
}
if ($targetConfig) {
    $argList += @("-c", "`"$targetConfig`"")
}

Write-Host "Starting $targetExe..."
$proc = Start-Process -FilePath $targetExe -ArgumentList $argList -WorkingDirectory $RepoRoot -PassThru

# 4. Wait briefly for the dashboard/PAC endpoint to become ready
$healthUrl = Get-HealthURL -CfgFile $targetConfig
$ready = $false
for ($i = 0; $i -lt 20; $i++) {
    if ($proc.HasExited) {
        throw "smartpac exited unexpectedly with code $($proc.ExitCode). Check smartpac.log for details."
    }
    if (Test-ServiceReady -Url $healthUrl) {
        $ready = $true
        break
    }
    Start-Sleep -Milliseconds 250
}

if ($ready) {
    Write-Host "smartpac restarted (PID: $($proc.Id)), service ready at $healthUrl"
} else {
    Write-Host "smartpac started (PID: $($proc.Id)), waiting for $healthUrl timed out — check smartpac.log if needed."
}
