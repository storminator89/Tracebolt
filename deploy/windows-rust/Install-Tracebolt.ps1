#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ManagerOrigin,
    [string]$ServerCAFile,
    [string]$AgentOrigin,
    [string]$InvitationBootstrap,
    [string]$AgentId,
    [string]$CredentialDirectory,
    [string]$Executable = (Join-Path $PSScriptRoot 'tracebolt-windows-agent.exe'),
    [ValidateRange(30,3600)][int]$IntervalSeconds = 60,
    [switch]$AcknowledgeBasicMetrics,
    [switch]$FreshApprovedIdentity
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Package-Preflight.ps1')
# Host-only progress. A missing progress sink must not interrupt cleanup.
function Show-TraceboltSetupStep([int]$Step, [string]$Caption) {
    try {
        $activity = 'Tracebolt  /  Windows basic agent'
        if ($Step -eq 0) {
            Write-Progress -Id 37 -Activity $activity -Completed
        } else {
            Write-Progress -Id 37 -Activity $activity -Status "Step $Step of 4  /  $Caption"
        }
    } catch { } # Optional host UI only.
}

if (!$AcknowledgeBasicMetrics) {
    throw 'Review CPU/RAM/system-volume/uptime transmission and supply -AcknowledgeBasicMetrics. Default onboarding generates a new local key automatically and awaits manager approval; no token is required.'
}
if ($PSBoundParameters.ContainsKey('ServerCAFile') -and [string]::IsNullOrWhiteSpace($ServerCAFile)) {
    throw 'Select a server CA PEM file, or omit -ServerCAFile to use the default trust selection.'
}
$mode = Get-TraceboltEnrollmentMode $PSBoundParameters
if ($mode -eq 'preprovided') {
    $CredentialDirectory = Assert-TraceboltPlainPath $CredentialDirectory -Directory
    foreach ($leaf in @('client.pem','client.key')) {
        $null = Assert-TraceboltPlainPath (Join-Path $CredentialDirectory $leaf)
    }
    if (!$ServerCAFile -and (Test-Path -LiteralPath (Join-Path $CredentialDirectory 'server-ca.pem'))) { $ServerCAFile = Join-Path $CredentialDirectory 'server-ca.pem' }
} elseif ($mode -eq 'invitation') {
    $InvitationBootstrap = Assert-TraceboltPlainPath $InvitationBootstrap
}
if ($ServerCAFile) { $ServerCAFile = Assert-TraceboltPlainPath $ServerCAFile }
$Executable = Assert-TraceboltPlainPath $Executable
$name = 'TraceboltRustAgent'
$bin = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Tracebolt Rust'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'TraceboltRust'
Test-TraceboltFreshService
if ((Test-Path -LiteralPath $bin) -or (Test-Path -LiteralPath $data)) {
    throw 'Existing installation or retained state found. No automatic adoption, upgrade or reset is supported.'
}
# Validate the exact Rust configuration and CA parser before any persistent mutation.
if (![Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'This package supports native Windows x64 only.'
}
$package = $null
$targetLock = $null
Initialize-TraceboltInstallerType
[Tracebolt.RustInstallerPath]::CheckServiceCreationAccess()
# Pin every existing target ancestor before reading its ACL. These are real
# native read/no-follow handles, retained until startup or failure completes.
$targetLease = [Tracebolt.InstallDirectoryLease]::Acquire([string[]]@((Split-Path -Parent $bin), (Split-Path -Parent $data)))
try {
    Show-TraceboltSetupStep 1 'Check the package and configuration'
    Assert-TraceboltInstallParent (Split-Path -Parent $bin) $targetLease
    Assert-TraceboltInstallParent (Split-Path -Parent $data) $targetLease
    # Do not invoke a candidate before strict package/hash and PE checks.
    $package = Open-TraceboltPackage -Executable $Executable -PackageDirectory $PSScriptRoot
    $Executable = $package.ExecutablePath
    $validationArguments = @('validate-config','--manager-origin',$ManagerOrigin,'--mode',$mode,'--interval-seconds',"$IntervalSeconds")
    if ($mode -ne 'preprovided') { $validationArguments += '--check-manager' }
    if ($AgentOrigin) { $validationArguments += '--agent-origin',$AgentOrigin }
    if ($AgentId) { $validationArguments += '--agent-id',$AgentId }
    if ($ServerCAFile) { $validationArguments += '--server-ca-file',$ServerCAFile }
    if ($mode -eq 'invitation') { $validationArguments += '--bootstrap',$InvitationBootstrap }
    if ($mode -eq 'preprovided') { $validationArguments += '--credential-directory',$CredentialDirectory }
    & $Executable @validationArguments
    if ($LASTEXITCODE -ne 0) { throw 'Preflight rejected configuration, CA or manager compatibility. No service, directory or identity was created. Follow the safe diagnostic code above; use matching manager/frontend and Rust basic packages.' }
    function Invoke-SC([string[]]$Arguments) {
        & "$env:SystemRoot\System32\sc.exe" @Arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Windows service configuration failed; staging is retained for inspection.' }
    }
    function Protect-Directory([string]$Path, [string]$ServiceRights) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
            $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        $serviceSid = (New-Object System.Security.Principal.NTAccount("NT SERVICE\$name")).Translate([System.Security.Principal.SecurityIdentifier])
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($serviceSid,$ServiceRights,'ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    Show-TraceboltSetupStep 2 'Stage the disabled Windows service'
    # Stage disabled. Automatic enrollment generates its own key; no invitation token is requested.
    $target = Join-Path $bin 'tracebolt-windows-agent.exe'
    New-TraceboltProtectedDirectory $bin $targetLease
    $targetLease.Pin($bin)
    New-TraceboltProtectedDirectory $data $targetLease
    $targetLease.Pin($data)
    New-Service -Name $name -BinaryPathName ('"{0}" service --directory "{1}"' -f $target,$data) -DisplayName 'Tracebolt Rust basic agent' -StartupType Disabled | Out-Null
    Invoke-SC -Arguments @('config',$name,'obj=','NT AUTHORITY\LocalService')
    Invoke-SC -Arguments @('sidtype',$name,'restricted')
    Protect-Directory $bin 'ReadAndExecute'
    Protect-Directory $data 'ReadAndExecute'
    $state = Join-Path $data 'state'
    New-TraceboltProtectedDirectory $state $targetLease
    $targetLease.Pin($state)
    Protect-Directory $state 'Modify'
    # Copy from the exact verified, still-locked handle, never reopen the input path.
    $output = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $package.ExecutableStream.Position = 0; $package.ExecutableStream.CopyTo($output); $output.Flush($true) } finally { $output.Dispose() }
    $targetLock = [IO.File]::Open($target, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    if ((Get-TraceboltStreamHash $targetLock) -cne $package.SHA256) { throw 'Installed executable checksum mismatch; disabled staging retained.' }
    if ($mode -eq 'preprovided') {
        foreach ($leaf in @('client.pem','client.key')) {
            Copy-Item -LiteralPath (Join-Path $CredentialDirectory $leaf) -Destination (Join-Path $data $leaf)
        }
    }
    if ($ServerCAFile) { Copy-Item -LiteralPath $ServerCAFile -Destination (Join-Path $data 'server-ca.pem') }
    $config = @{
        schemaVersion = 'tracebolt.rust-windows-basic.v1'; managerOrigin = $ManagerOrigin;
        agentId = $AgentId; agentOrigin = $AgentOrigin; enrollmentMode = $mode;
        basicMetricsAcknowledged = $true; intervalSeconds = $IntervalSeconds
    }
    $json = $config | ConvertTo-Json
    [IO.File]::WriteAllText((Join-Path $data 'config.json'), $json, (New-Object Text.UTF8Encoding($false)))
    Show-TraceboltSetupStep 3 'Initialize the local device identity'
    $initArguments = @('init','--directory',$data)
    if ($mode -eq 'invitation') { $initArguments += '--bootstrap',$InvitationBootstrap }
    & $target @initArguments
    if ($LASTEXITCODE -ne 0) { throw 'Initialization failed. Service remains disabled. Do not delete or reset sender state.' }
    if ($mode -eq 'invitation') {
        # Release the progress area before the private console takes input.
        Show-TraceboltSetupStep 0
        & $target claim-invitation --directory $data
        if ($LASTEXITCODE -ne 0) { throw 'Optional invitation claim failed. Service remains disabled; state retained. Retry the claim-invitation command with hidden local input.' }
    }
    Show-TraceboltSetupStep 4 'Configure and start the Windows service'
    Invoke-SC -Arguments @('failure',$name,'reset=','86400','actions=','restart/60000/restart/60000/restart/60000')
    # A full-path atomic health rename needs FILE_ADD_FILE on its destination
    # directory. Hand off only the exact, finally protected state leaf before
    # enabling the first service cycle; all other pins remain held. A failed
    # protection check must leave this fresh service disabled, not auto-startable.
    $targetLease.HandoffRuntimeStateForServiceStart()
    Invoke-SC -Arguments @('config',$name,'start=','delayed-auto')
    Start-Service -Name $name
    Show-TraceboltSetupStep 0
    if ($mode -ne 'preprovided') {
        Write-Host 'Review the new device and compare its public key fingerprint in the manager. Reporting starts after approval.'
    }
    Write-Host 'Service started. Confirm a fresh accepted report in the manager.'
} finally {
    if ($null -ne $targetLock) { $targetLock.Dispose() }
    if ($null -ne $package) { foreach ($stream in $package.Streams) { $stream.Dispose() } }
    $targetLease.Dispose()
    Show-TraceboltSetupStep 0
}
