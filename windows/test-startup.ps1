# Launch both shipped formats on a clean Windows runner. The renderer sets
# its versioned window title only after the authenticated dashboard renders.
$ErrorActionPreference = 'Stop'
$version = (Get-Content "$PSScriptRoot/package.json" -Raw | ConvertFrom-Json).version
$dist = Resolve-Path "$PSScriptRoot/../build/windows"
$root = Join-Path $env:RUNNER_TEMP "Certify startup $([guid]::NewGuid())"
New-Item -ItemType Directory -Path $root | Out-Null

function Test-CertifyStartup([string]$exe, [string]$format) {
    $env:CERTIFY_TEST_DIR = Join-Path $root $format
    $process = Start-Process -FilePath $exe -PassThru
    try {
        $deadline = (Get-Date).AddSeconds(75)
        do {
            Start-Sleep -Milliseconds 500
            $dashboard = Get-Process -Name Certify -ErrorAction SilentlyContinue |
                Where-Object { $_.MainWindowTitle -eq "Certify $version" }
            if ($dashboard) {
                Write-Host "$format loaded the Certify $version dashboard"
                return
            }
            if ($process.HasExited) { throw "$format exited before loading the dashboard" }
        } while ((Get-Date) -lt $deadline)
        throw "$format failed to load the dashboard within 75 seconds"
    } finally {
        if (!$process.HasExited) {
            $process.Kill($true)
            $process.WaitForExit()
        }
    }
}

Test-CertifyStartup "$dist/Certify-Portable-$version.exe" 'Portable'
$installPath = Join-Path $root 'Installed Certify'
$installer = Start-Process -FilePath "$dist/Certify-Setup-$version.exe" -ArgumentList "/S /D=$installPath" -Wait -PassThru
if ($installer.ExitCode -ne 0) { throw "Installer exited with $($installer.ExitCode)" }
Test-CertifyStartup "$installPath/Certify.exe" 'Installed'
