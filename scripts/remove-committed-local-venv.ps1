$ErrorActionPreference = "Stop"

Write-Warning "This script only removes the known generated environment from the current Git index and working tree. It does NOT erase historical commits or cached GitHub objects. A history rewrite and force-push require a separate approved maintenance operation."

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $repoRoot
try {
    $tracked = @(git ls-files -- "~/.venvs/infosec-toolkit-audit/**" "~/.venvs/infosec-toolkit-audit/pyvenv.cfg")
    if ($LASTEXITCODE -ne 0) {
        throw "Unable to inspect Git's tracked files."
    }

    if ($tracked.Count -gt 0) {
        Write-Host "Removing the accidentally committed audit virtual environment from Git tracking..."
        git rm -r --cached -- "~/.venvs/infosec-toolkit-audit"
        if ($LASTEXITCODE -ne 0) {
            throw "Git could not remove the audit virtual environment from the index."
        }
    }

    $localExport = Join-Path $repoRoot "~/.venvs/infosec-toolkit-audit"
    $marker = Join-Path $localExport "pyvenv.cfg"
    if (Test-Path -LiteralPath $marker) {
        Write-Host "Removing the known generated audit virtual environment from the working tree..."
        Remove-Item -LiteralPath $localExport -Recurse -Force
    }

    Write-Host "Current-index cleanup finished. This does not remove historical Git objects. Verify the current index with: git ls-files -- '~/**'"
}
finally {
    Pop-Location
}
