#================================================================================================================
# Name        : windows.ps1
# Version     : 0.1.0-dev
# Author      : GASTIGER Arnaud
# Function    : Installs the MSI, and follows a certificate in IIS.
# Description : - Needs the real gateway: the test server of AegisEST, with a simulated authority.
#               - Installs IIS and changes this machine: use a disposable one, as an administrator.
# Usage       : tests\Package\windows.ps1 -Old <msi> -New <msi> -Gateway <AegisEST.TestServer.dll>
#================================================================================================================

param(
    [Parameter(Mandatory)] [string] $Old,
    [Parameter(Mandatory)] [string] $New,
    [Parameter(Mandatory)] [string] $Gateway
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$data = "$env:ProgramData\AegisESTClient"
$client = "$env:ProgramFiles\AegisESTClient\aegisest-client.exe"
$work = (New-Item -ItemType Directory "$env:TEMP\aegisest-package-$([guid]::NewGuid().ToString('N'))").FullName

function Step([string] $text) { Write-Host "== $text" }
function Assert($condition, [string] $text) { if (-not $condition) { throw "FAILED: $text" } }
function Invoke-Installer([string[]] $arguments) {
    $log = "$work\msi-$([guid]::NewGuid().ToString('N')).log"
    $process = Start-Process msiexec.exe ($arguments + '/quiet', '/norestart', '/l*v', "`"$log`"") -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        Select-String $log -Pattern 'value 3|^Error |CustomAction' | Select-Object -First 30 | Out-Host
        throw "FAILED: msiexec $arguments returned $($process.ExitCode)"
    }
}
function Invoke-Client { & $client @args | Out-Host; Assert ($LASTEXITCODE -eq 0) "aegisest-client $args returned $LASTEXITCODE" }
function Get-Status { Get-Content "$data\status\web.json" -Raw | ConvertFrom-Json }

# What the site presents, as a SHA-256 thumbprint.
function Get-Presented {
    $tcp = [Net.Sockets.TcpClient]::new('127.0.0.1', 443)
    try {
        $tls = [Net.Security.SslStream]::new($tcp.GetStream(), $false, { $true })
        $tls.AuthenticateAsClient('localhost')
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($tls.RemoteCertificate)
        $certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
    }
    finally { $tcp.Dispose() }
}
function Assert-InUse {
    $status = Get-Status
    Assert ((Get-Presented) -eq $status.certificate_thumbprint) 'the site presents another certificate than the client has.'
    Assert ($status.service_status -eq 'ok') "the service is $($status.service_status)."
}
function Invoke-Pass {
    Start-ScheduledTask AegisESTClient
    do { Start-Sleep -Milliseconds 500 } while ((Get-ScheduledTask AegisESTClient).State -eq 'Running')
    $result = (Get-ScheduledTaskInfo AegisESTClient).LastTaskResult
    Assert ($result -eq 0) "the task returned $result."
}

# The server stops when its input closes.
$start = [Diagnostics.ProcessStartInfo]::new('dotnet', "`"$Gateway`" `"$work\gateway`"")
$start.RedirectStandardInput = $start.RedirectStandardOutput = $true
$server = [Diagnostics.Process]::Start($start)
function Send([string] $command) {
    $server.StandardInput.WriteLine($command)
    while (($line = $server.StandardOutput.ReadLine()) -notmatch '^= ') { Assert ($null -ne $line) 'the gateway stopped.'; $line }
    Assert ($line -eq '= 0') "$command returned $line"
}

try {
    $gatewayInfo = $server.StandardOutput.ReadLine() | ConvertFrom-Json

    Step 'IIS, with a certificate of the administrator'
    Install-WindowsFeature Web-Server -IncludeManagementTools | Out-Null
    Import-Module IISAdministration
    $first = New-SelfSignedCertificate -DnsName localhost -CertStoreLocation Cert:\LocalMachine\My
    New-IISSiteBinding -Name 'Default Web Site' -BindingInformation '*:443:' -Protocol https `
        -CertificateThumbPrint $first.Thumbprint -CertStoreLocation Cert:\LocalMachine\My
    netsh http show sslcert | Select-String ':443$' | Out-Host

    Step 'Installation'
    Invoke-Installer '/i', "`"$Old`""
    $task = Get-ScheduledTask AegisESTClient
    Assert ($task.Principal.UserId -in 'SYSTEM', 'S-1-5-18') "the task runs as $($task.Principal.UserId)."
    Assert ($task.Settings.StartWhenAvailable) 'the task does not catch up a missed hour.'
    Assert ((Get-Acl (Split-Path $client)).AreAccessRulesProtected) 'the folder of the program has the rights of its parent.'
    Invoke-Pass
    Assert (-not (Test-Path "$data\status")) 'the client did something without a configuration.'

    Step 'Enrollment'
    Copy-Item $gatewayInfo.root "$data\authorities.pem"
    @{
        gateway  = @{ url = $gatewayInfo.url; trusted_authorities = 'authorities.pem' }
        services = @{
            web = @{
                label = $gatewayInfo.label; device = $gatewayInfo.device; subject = "CN=$($gatewayInfo.name)"
                dns_names = @($gatewayInfo.name)
                iis = @{ bindings = @('0.0.0.0:443'); restart_services = @('W3SVC') }
            }
        }
    } | ConvertTo-Json -Depth 5 | Set-Content "$data\config.json"
    Send 'validity 90' | Out-Null
    $code = (Send "enroll $($gatewayInfo.device) $($gatewayInfo.profile)") -match '^Code:' -replace '^Code:\s*'
    $code | & $client enroll web | Out-Host
    Assert ($LASTEXITCODE -eq 0) "enrollment returned $LASTEXITCODE"
    Assert-InUse
    Assert ((Get-Presented) -ne $first.GetCertHashString('SHA256')) 'the site still presents the first certificate.'
    Invoke-Client check

    Step 'Renewal by the scheduled task, as SYSTEM'
    $enrolled = Get-Presented
    Send 'validity 86400' | Out-Null
    $wait = ([datetime](Get-Status).next_renewal).ToUniversalTime() - [datetime]::UtcNow
    if ($wait -gt [timespan]::Zero) { Start-Sleep -Duration $wait }
    Invoke-Pass
    Assert ((Get-Presented) -ne $enrolled) 'the task did not renew the certificate.'
    Assert-InUse
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'AegisESTClient' }
    Assert ($events.Message -match 'completed') 'the event log does not show the renewal.'

    Step 'Update of the program'
    Invoke-Installer '/i', "`"$New`""
    Assert (Get-ScheduledTask AegisESTClient) 'the task is gone.'
    Invoke-Pass
    Assert-InUse

    Step 'Return to the previous certificate'
    $before = Get-Presented
    Invoke-Client renew web --force
    Invoke-Client rollback web
    Assert ((Get-Presented) -eq $before) 'the previous certificate is not back.'
    Invoke-Client renew web --force
    Assert-InUse

    Step 'Removal'
    $last = Get-Presented
    Invoke-Installer '/x', "`"$New`""
    Assert (-not (Test-Path $client)) 'the program remains.'
    Assert (-not (Get-ScheduledTask AegisESTClient -ErrorAction Ignore)) 'the task remains.'
    Restart-Service W3SVC
    Assert ((Get-Presented) -eq $last) 'the site lost its certificate.'
    Write-Host 'The package works.'
}
catch {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'AegisESTClient' } -MaxEvents 20 -ErrorAction Ignore |
        Format-Table TimeCreated, LevelDisplayName, Message -Wrap | Out-Host
    if (Test-Path "$data\status\web.json") { Get-Content "$data\status\web.json" | Out-Host }
    throw
}
finally {
    $server.StandardInput.Close()
    $server.WaitForExit(10000) | Out-Null
}
