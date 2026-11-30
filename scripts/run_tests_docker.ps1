# Run SOCify's tests on Linux, as CI does, from a Windows checkout: the isolated analysis service in its own hardened
# container, the tests in a second container without network, the working tree copied in. See run_tests_docker.sh.
#
#   .\scripts\run_tests_docker.ps1 fast tests/integration/test_containment.py -x
#   .\scripts\run_tests_docker.ps1 unit
#   .\scripts\run_tests_docker.ps1 e2e
#   .\scripts\run_tests_docker.ps1 geometry
param(
    [ValidateSet("fast", "unit", "e2e", "geometry")][string]$Mode = "fast",
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$PytestArgs = @()
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$workers = if ($env:SOCIFY_E2E_WORKERS) { $env:SOCIFY_E2E_WORKERS } else { "4" }
switch ($Mode) {
    "unit" { $PytestArgs = @("-n", "auto", "--cov=socify", "--cov-branch", "--cov-report=term-missing:skip-covered", "--cov-fail-under=90") + $PytestArgs }
    "e2e" { $PytestArgs = @("-m", "e2e", "-n", $workers, "--dist", "loadscope", "tests/e2e") + $PytestArgs }
    "geometry" { $PytestArgs = @("-m", "e2e", "-n", $workers, "tests/e2e/test_visual_geometry_audit.py") + $PytestArgs }
}
$env:COMPOSE_PROJECT_NAME = "socify-test"
$compose = @("compose", "-f", "docker-compose.test.yml")
$scratch = Join-Path ([IO.Path]::GetTempPath()) ("socify-test-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $scratch | Out-Null
$snapshot = Join-Path $scratch "socify-tree.tar"
$status = 1
$clock = [Diagnostics.Stopwatch]::StartNew()
try {
    & docker @compose build --quiet; if ($LASTEXITCODE) { throw "image build failed" }
    & docker @compose up --detach --wait tests; if ($LASTEXITCODE) { throw "test stack did not start" }
    & python -m tools.test_snapshot $snapshot; if ($LASTEXITCODE) { throw "snapshot failed" }
    $container = (& docker @compose ps --quiet tests).Trim()
    # Windows PowerShell pipes text, not bytes: the tar reaches docker cp as standard input of its own process.
    $copy = Start-Process docker -ArgumentList @("cp", "--archive", "-", "${container}:/work") -RedirectStandardInput $snapshot -NoNewWindow -Wait -PassThru
    if ($copy.ExitCode) { throw "copying the tree into the test container failed" }
    Write-Host "ready in $([int]$clock.Elapsed.TotalSeconds) s; running: pytest $($PytestArgs -join ' ')"
    # The image carries the production service settings; the tests run with the development defaults, as in CI.
    & docker @compose exec -T tests env -u SOCIFY_ENV -u SOCIFY_DATABASE -u SOCIFY_HOST -u SOCIFY_PORT python -m pytest -q @PytestArgs
    $status = $LASTEXITCODE
    Write-Host "pytest exit $status after $([int]$clock.Elapsed.TotalSeconds) s"
}
finally {
    & docker @compose down --volumes --remove-orphans *> $null
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
exit $status
