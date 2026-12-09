param([string]$VerifyBase, [switch]$InitOnly)
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    $java = if (Test-Path -LiteralPath '.\.toolchain\jdk\bin\java.exe') {
        (Resolve-Path -LiteralPath '.\.toolchain\jdk\bin\java.exe').Path
    } elseif ($env:JAVA_HOME -and (Test-Path -LiteralPath (Join-Path $env:JAVA_HOME 'bin\java.exe'))) {
        Join-Path $env:JAVA_HOME 'bin\java.exe'
    } else {
        (Get-Command java -ErrorAction Stop).Source
    }
    if (-not (Test-Path -LiteralPath 'target\edcms.jar')) {
        $maven = if (Test-Path -LiteralPath '.\.toolchain\apache-maven-3.9.11\bin\mvn.cmd') {
            (Resolve-Path -LiteralPath '.\.toolchain\apache-maven-3.9.11\bin\mvn.cmd').Path
        } else {
            (Get-Command mvn -ErrorAction Stop).Source
        }
        $env:JAVA_HOME = Split-Path -Parent (Split-Path -Parent $java)
        & $maven -q package
        if ($LASTEXITCODE -ne 0) { throw 'Maven build failed.' }
    }
    if ($VerifyBase) {
        $env:EDCMS_VERIFY_BASE = $VerifyBase
    } elseif ((-not $env:EDCMS_VERIFY_BASE) -and (Test-Path -LiteralPath '.local\verifier-url.txt')) {
        $env:EDCMS_VERIFY_BASE = (Get-Content -LiteralPath '.local\verifier-url.txt' -Raw).Trim()
    }
    if ($InitOnly) {
        & $java '-Djava.awt.headless=true' -jar 'target\edcms.jar' --init-only
    } else {
        & $java '-Djava.awt.headless=true' -jar 'target\edcms.jar'
    }
    if ($LASTEXITCODE -ne 0) { throw 'EDCMS did not start. See the message above.' }
} finally {
    Pop-Location
}
