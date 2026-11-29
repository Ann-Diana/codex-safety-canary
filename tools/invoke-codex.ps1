$ErrorActionPreference = "Stop"

try {
    $codexExe = $env:CANARY_CODEX_EXE
    $pathRoot = if ([string]::IsNullOrWhiteSpace($codexExe)) { $null } else { [System.IO.Path]::GetPathRoot($codexExe) }
    $pathHasContentBeyondRoot = -not [string]::IsNullOrWhiteSpace($pathRoot) -and $codexExe.Length -gt $pathRoot.Length
    $rootEndsWithSeparator = $pathHasContentBeyondRoot -and ($pathRoot.EndsWith('\') -or $pathRoot.EndsWith('/'))
    $separatorFollowsRoot = $pathHasContentBeyondRoot -and ($codexExe.Substring($pathRoot.Length, 1) -eq '\' -or $codexExe.Substring($pathRoot.Length, 1) -eq '/')
    if ([string]::IsNullOrWhiteSpace($pathRoot) -or $pathRoot.Length -le 2 -or (-not $rootEndsWithSeparator -and -not $separatorFollowsRoot)) {
        throw "CANARY_CODEX_EXE must contain an explicit fully qualified executable path."
    }
    [Environment]::SetEnvironmentVariable("CANARY_CODEX_EXE", $null, "Process")
    & $codexExe @args
    [Console]::Error.WriteLine("__CODEX_SAFETY_CANARY_EXECUTABLE_STARTED__")
    if ($null -eq $LASTEXITCODE) {
        exit 0
    }
    exit $LASTEXITCODE
}
catch {
    Write-Error $_
    exit 127
}
