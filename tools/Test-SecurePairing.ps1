#Requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory)][string]$AndroidRepo)

$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Run on Windows with Schannel TLS 1.3.' }
$root = (Get-Item -LiteralPath $AndroidRepo).FullName
$helper = 'tools/Start-SecurePairingPeer.ps1'
$fixture = 'app/src/test/java/com/usbanywhere/server/SecurePairingPeer.kt'
$origin = git -C $root remote get-url origin
if ($LASTEXITCODE -ne 0 -or $origin -notmatch '^(https://github\.com/|git@github\.com:)(Syntax-Read3r|oscarlosu-lab)/USBAnywhere-Android(\.git)?$' -or
    $root.StartsWith('\\') -or !(Test-Path -LiteralPath (Join-Path $root '.git'))) {
    throw 'Expected a reviewed local USBAnywhere-Android checkout.'
}
if (!(Test-Path -LiteralPath (Join-Path $root $helper) -PathType Leaf)) {
    throw 'Paired check pending. The reviewed Android peer is missing.'
}

function Assert-ReviewedSource([string]$Path, [string]$Expected) {
    $text = [IO.File]::ReadAllText($Path).Replace([string][char]13, '')
    $digest = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($text))
    if ([Convert]::ToHexString($digest) -ne $Expected) {
        throw 'Android test entry point changed. Review the local helper and fixture before updating their checksums.'
    }
}

function Start-TestProcess([string]$File, [string[]]$Arguments, [string]$Location, [bool]$WindowsTest) {
    $info = [Diagnostics.ProcessStartInfo]::new($File)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WindowStyle = 'Hidden'
    $info.WorkingDirectory = $Location
    foreach ($arg in $Arguments) { $info.ArgumentList.Add($arg) }
    if ($WindowsTest) { $info.Environment['USBANYWHERE_TEST_PEER_DIR'] = $work }
    elseif (!$env:ANDROID_HOME -and !$env:ANDROID_SDK_ROOT) {
        $info.Environment['ANDROID_HOME'] = Join-Path $env:LOCALAPPDATA 'Android/Sdk'
    }
    return [Diagnostics.Process]::Start($info)
}

$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$leaf = 'usbanywhere-' + [Guid]::NewGuid().ToString('N')
$work = Join-Path $temp $leaf
$directory = [IO.DirectoryInfo]::new($work)
$security = [Security.AccessControl.DirectorySecurity]::new()
$security.SetAccessRuleProtection($true, $false)
$security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent().User, 'FullControl',
    'ContainerInherit,ObjectInherit', 'None', 'Allow'))
[IO.FileSystemAclExtensions]::Create($directory, $security)
$pc = $android = $null
$deadline = [DateTime]::UtcNow.AddMinutes(5)
try {
    # Build an isolated snapshot so an active Gradle build in the sibling checkout is undisturbed.
    $snapshot = Join-Path $work 'android'
    $paths = git -C $root -c core.quotepath=false ls-files --cached --others --exclude-standard -- app/src app/build.gradle.kts app/proguard-rules.pro gradle gradle.properties gradlew.bat settings.gradle.kts build.gradle.kts $helper
    if ($LASTEXITCODE -ne 0) { throw 'Could not enumerate Android sources.' }
    foreach ($path in $paths) {
        $source = [IO.Path]::GetFullPath($path, $root)
        if (!$source.StartsWith($root + '\') -or [IO.Path]::IsPathRooted($path)) { throw 'Invalid source path.' }
        if (!(Test-Path -LiteralPath $source -PathType Leaf)) { continue }
        if ((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked source refused.' }
        $target = [IO.Path]::GetFullPath($path, $snapshot)
        if (!$target.StartsWith($snapshot + '\')) { throw 'Invalid snapshot path.' }
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
        [IO.File]::Copy($source, $target)
    }
    Assert-ReviewedSource (Join-Path $snapshot $helper) '1353E7501056971DA996F88C3DD7926DB2436C41AD5901CA33AAF84CD62CB03C'
    Assert-ReviewedSource (Join-Path $snapshot $fixture) 'A50387F1EE9028924E03DEA21FD498FDFE6A9397E2941B50638248A382F6D6B4'
    $pc = Start-TestProcess 'dotnet.exe' @('test', 'client/tests/USBAnywhere.Tests', '-c', 'Release',
        '--filter', 'FullyQualifiedName=USBAnywhere.Tests.SecurePairingInterop.VerifyPeer') (Split-Path -Parent $PSScriptRoot) $true
    while (!(Test-Path -LiteralPath (Join-Path $work 'client.sha256'))) {
        if ($pc.HasExited -or [DateTime]::UtcNow -gt $deadline) { throw 'Windows peer did not start.' }
        Start-Sleep -Milliseconds 150
    }
    $android = Start-TestProcess (Join-Path $PSHOME 'pwsh.exe') @('-NoProfile', '-NonInteractive', '-File',
        (Join-Path $snapshot $helper), '-WorkDir', $work) $snapshot $false
    while (!$pc.WaitForExit(200)) {
        if ($android.HasExited) { throw 'Android peer stopped before the Windows test finished.' }
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Paired check timed out.' }
    }
    if ($pc.ExitCode -ne 0 -or !(Test-Path -LiteralPath (Join-Path $work 'verified'))) { throw 'Paired check failed.' }
    [IO.File]::WriteAllText((Join-Path $work 'stop'), '')
    if (!$android.WaitForExit(30000) -or $android.ExitCode -ne 0) { throw 'Android peer did not exit cleanly.' }
    Write-Output 'PASS: mutual TLS 1.3, DEVLIST, IMPORT, GET_CONFIGURATION RET_SUBMIT, lease release, rejected unapproved PC and incorrect server pin.'
} finally {
    try { [IO.File]::WriteAllText((Join-Path $work 'stop'), '') }
    finally {
        foreach ($process in @($android, $pc)) {
            if ($null -eq $process) { continue }
            try {
                if (!$process.WaitForExit(5000)) { $process.Kill($true); $process.WaitForExit(5000) | Out-Null }
            } finally { $process.Dispose() }
        }
        # Dispose normally deletes the CNG keys. Also clean up if the test host was killed.
        foreach ($suffix in 'pc', 'unknown') {
            $name = "USBAnywhere.Test.$leaf.$suffix"
            if ([Security.Cryptography.CngKey]::Exists($name)) {
                $key = [Security.Cryptography.CngKey]::Open($name)
                try { $key.Delete() } finally { $key.Dispose() }
            }
        }
        $resolved = (Get-Item -LiteralPath $work).FullName
        if ($resolved -ne [IO.Path]::GetFullPath((Join-Path $temp $leaf)) -or
            (Get-Item -LiteralPath $work).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Refusing to remove an unexpected directory.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
