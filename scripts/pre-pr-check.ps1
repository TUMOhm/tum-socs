<#
.SYNOPSIS
    Local Pre-PR Quality & CI Parity Gate for TUM-OpenSIEM.
.DESCRIPTION
    Mirrors GitHub Actions CI + SonarCloud checks locally before pushing a PR:
    1. Governance: scripts/check-leakage.py + scripts/validate-docs.py
    2. Frontend (Tum.Siem.Web): oxlint, tsc -b --noEmit, node --test (LCOV), vite build
    3. Backend (.NET 8.0 Docker): dotnet test --configuration Release (optional -DotnetFilter + coverage)
    4. Optional CodeRabbit local review (-RunCodeRabbit)
#>

[CmdletBinding()]
param(
    [string]$DotnetFilter = '',
    [switch]$SkipDotnet,
    [switch]$SkipWeb,
    [switch]$LocalDotnet,
    [switch]$WithCoverage,
    [switch]$RunCodeRabbit
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Push-Location $repoRoot

try {
    Write-Host "=== [1/4] Governance: Conflict, Leakage & Docs Gates ===" -ForegroundColor Cyan
    git diff --check
    if ($LASTEXITCODE -ne 0) { throw "git diff --check failed." }
    git diff --cached --check
    if ($LASTEXITCODE -ne 0) { throw "git diff --cached --check failed." }
    python scripts/check-leakage.py
    if ($LASTEXITCODE -ne 0) { throw "check-leakage.py failed." }
    python scripts/validate-docs.py
    if ($LASTEXITCODE -ne 0) { throw "validate-docs.py failed." }

    if (-not $SkipWeb) {
        Write-Host "`n=== [2/4] Frontend: Lint, Typecheck, Unit Tests, Build ===" -ForegroundColor Cyan
        Push-Location Tum.Siem.Web
        try {
            npm run lint
            if ($LASTEXITCODE -ne 0) { throw "npm run lint failed." }
            npx tsc -b --noEmit
            if ($LASTEXITCODE -ne 0) { throw "npx tsc -b --noEmit failed." }

            if ($WithCoverage) {
                New-Item -ItemType Directory -Path coverage -Force | Out-Null
                try {
                    node --experimental-strip-types --test --experimental-test-coverage --test-reporter=lcov --test-reporter-destination=coverage/lcov.info "src/**/*.test.ts" "../tests/Tum.Siem.Web.Unit/*.test.ts"
                    if ($LASTEXITCODE -ne 0) { throw "Web unit tests with LCOV coverage failed." }
                } finally {
                    Remove-Item -Recurse -Force coverage -ErrorAction SilentlyContinue
                }
            } else {
                npm run test:unit
                if ($LASTEXITCODE -ne 0) { throw "npm run test:unit failed." }
            }

            npm run build
            if ($LASTEXITCODE -ne 0) { throw "npm run build failed." }
        } finally {
            Pop-Location
        }
    }

    if (-not $SkipDotnet) {
        Write-Host "`n=== [3/4] Backend: .NET 8.0 Test Suite ===" -ForegroundColor Cyan
        $dotnetArgs = @('test', 'tests/Tum.Log.Tests/Tum.Log.Tests.csproj', '--configuration', 'Release', '--logger', 'console;verbosity=normal')
        if (-not [string]::IsNullOrWhiteSpace($DotnetFilter)) {
            $dotnetArgs += @('--filter', $DotnetFilter)
        }
        if ($WithCoverage) {
            $dotnetArgs += @('--collect:XPlat Code Coverage;Format=opencover', '--results-directory', '/src/TestResults')
        }

        try {
            if ($LocalDotnet) {
                $localArgs = $dotnetArgs | ForEach-Object { $_ -replace '^/src/', '' }
                $liveVars = @('TUM_TEST_POSTGRES_CONN', 'TUM_TEST_CLICKHOUSE_ENDPOINT', 'TUM_TEST_EBPF', 'TUM_TEST_AWS_EMULATOR_DIR', 'TUM_TEST_SYSLOG_PERF', 'TUM_ADVERSARIAL_RECORD', 'TUM_WINDOWS_EVENT_CHANNELS')
                $savedVars = @{}
                foreach ($v in $liveVars) {
                    if (Test-Path "Env:$v") {
                        $savedVars[$v] = (Get-Item "Env:$v").Value
                        Remove-Item "Env:$v" -ErrorAction SilentlyContinue
                    }
                }
                try {
                    & dotnet @localArgs
                    if ($LASTEXITCODE -ne 0) { throw "Local dotnet test run failed." }
                } finally {
                    foreach ($kv in $savedVars.GetEnumerator()) {
                        Set-Item "Env:$($kv.Key)" $kv.Value
                    }
                }
            } else {
                & docker run --rm -v "${PWD}:/src" -v tum-nuget-cache:/root/.nuget/packages -w /src mcr.microsoft.com/dotnet/sdk:8.0 dotnet @dotnetArgs
                if ($LASTEXITCODE -ne 0) { throw "Docker .NET 8.0 test run failed." }
            }
        } finally {
            Remove-Item -Recurse -Force TestResults -ErrorAction SilentlyContinue
        }
    }

    if ($RunCodeRabbit) {
        Write-Host "`n=== [4/4] Local CodeRabbit Review ===" -ForegroundColor Cyan
        if (Get-Command coderabbit -ErrorAction SilentlyContinue) {
            coderabbit review --agent
            if ($LASTEXITCODE -ne 0) { throw "coderabbit review --agent failed." }
        } else {
            Write-Host "coderabbit CLI not installed; skipping local AI review." -ForegroundColor Yellow
        }
    }

    Write-Host "`n[PASS] All Pre-PR checks succeeded!" -ForegroundColor Green
} finally {
    Pop-Location
}
