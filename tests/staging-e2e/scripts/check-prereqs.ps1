# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

<#
.SYNOPSIS
    Checks local QA prerequisites for TUM-OpenSIEM End-to-End Staging (Phase 1 & Phase 2).
.DESCRIPTION
    Verifies required and optional CLI tools without modifying system state.
    Exits with code 0 when all Phase 1 Core tools are present; exits with code 1 otherwise.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$groups = @(
    @{ Name = 'Phase 1 Core Runtime (Required)'; Required = $true; Tools = @('docker', 'dotnet', 'node', 'npm', 'python', 'git', 'java') },
    @{ Name = 'Phase 1 QA & Reporting (Recommended)'; Required = $false; Tools = @('allure', 'k6', 'openssl', 'mkcert') },
    @{ Name = 'Phase 2 K8s & Supply-Chain (Optional)'; Required = $false; Tools = @('kubectl', 'helm', 'kind', 'trivy', 'cosign', 'syft', 'gh') }
)

$missingRequired = @()

Write-Host '========================================================================' -ForegroundColor Cyan
Write-Host ' TUM-OpenSIEM QA Staging Prerequisite Check' -ForegroundColor Cyan
Write-Host '========================================================================' -ForegroundColor Cyan

foreach ($g in $groups) {
    Write-Host "`n--- $($g.Name) ---" -ForegroundColor White
    foreach ($tool in $g.Tools) {
        $cmd = Get-Command $tool -ErrorAction SilentlyContinue
        if ($cmd) {
            Write-Host ("  [OK]      {0,-10} -> {1}" -f $tool, $cmd.Source) -ForegroundColor Green
        } else {
            Write-Host ("  [MISSING] {0,-10}" -f $tool) -ForegroundColor Yellow
            if ($g.Required) {
                $missingRequired += $tool
            }
        }
    }
}

Write-Host ''
if ($missingRequired.Count -gt 0) {
    Write-Host "Missing required Phase 1 runtime tools: $($missingRequired -join ', ')" -ForegroundColor Red
    exit 1
}

Write-Host 'All required Phase 1 runtime tools are installed.' -ForegroundColor Green
exit 0
