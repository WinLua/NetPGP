param(
    [Parameter(Mandatory)][string] $Hkpd,
    [Parameter(Mandatory)][string] $LibreSslBin,
    [Parameter(Mandatory)][string] $PublicKeyring,
    [Parameter(Mandatory)][string] $Lookup,
    [Parameter(Mandatory)][string] $Results
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this temporary Service Control Manager test from elevated PowerShell 7.'
}

$name = 'WinLuaHkpdTest' + [Guid]::NewGuid().ToString('N')
$stage = Join-Path $env:ProgramData $name
$staged = $false
$registration = $false
$checks = [ordered]@{}
$failure = $null
$idleClient = $null
$http = $null

function Invoke-Sc([string[]] $Arguments) {
    $output = & "$env:SystemRoot/System32/sc.exe" @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($output -join "`n") }
}

function Confirm-Check([string] $Check, [bool] $Succeeded) {
    $checks[$Check] = $Succeeded
    if (!$Succeeded) { throw "Check failed: $Check" }
}

try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    $staged = $true
    $exe = Join-Path $stage 'hkpd.exe'
    $ring = Join-Path $stage 'pubring.gpg'
    $dll = Join-Path $stage 'libcrypto-50.dll'
    Copy-Item -LiteralPath $Hkpd -Destination $exe
    Copy-Item -LiteralPath $PublicKeyring -Destination $ring
    Copy-Item -LiteralPath (Join-Path $LibreSslBin 'libcrypto-50.dll') -Destination $dll
    & "$env:SystemRoot/System32/icacls.exe" $stage '/grant' '*S-1-5-19:(OI)(CI)(RX)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not give LocalService read access to the test files.' }

    $reserve = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $reserve.Start()
    try { $port = $reserve.LocalEndpoint.Port } finally { $reserve.Stop() }

    $command = '"{0}" --service --keyring "{1}" --port {2}' -f $exe, $ring, $port
    Invoke-Sc @('create', $name, 'binPath=', $command, 'obj=', 'NT AUTHORITY\LocalService', 'start=', 'demand')
    $registration = $true
    Start-Service -Name $name
    $service = Get-Service -Name $name
    $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    Confirm-Check 'SCM reports Running' ($service.Status -eq 'Running')

    $listeners = @(Get-NetTCPConnection -LocalPort $port -State Listen)
    Confirm-Check 'Only 127.0.0.1 is listening' ($listeners.Count -eq 1 -and $listeners[0].LocalAddress -eq '127.0.0.1')
    $serverPid = $listeners[0].OwningProcess
    $http = [Net.Http.HttpClient]::new()
    $http.Timeout = [TimeSpan]::FromSeconds(5)
    $query = [Uri]::EscapeDataString($Lookup)
    $response = $http.GetStringAsync("http://127.0.0.1:$port/pks/lookup?op=get&search=$query").GetAwaiter().GetResult()
    Confirm-Check 'HKP get returns an armored public key' ($response.Contains('-----BEGIN PGP PUBLIC KEY BLOCK-----'))
    $index = $http.GetStringAsync("http://127.0.0.1:$port/pks/lookup?op=index&search=$query&options=json").GetAwaiter().GetResult()
    Confirm-Check 'HKP index finds the requested public key' ($index.Contains($Lookup))

    $idleClient = [Net.Sockets.TcpClient]::new('127.0.0.1', $port)
    Start-Sleep -Milliseconds 100
    $timer = [Diagnostics.Stopwatch]::StartNew()
    Invoke-Sc @('stop', $name)
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(5))
    $timer.Stop()
    Confirm-Check 'SCM stop completes with an idle client' ($service.Status -eq 'Stopped')
    $record = Get-CimInstance Win32_Service -Filter "Name='$name'"
    Confirm-Check 'Service reports exit code zero' ($record.ExitCode -eq 0)
    $process = Get-Process -Id $serverPid -ErrorAction SilentlyContinue
    if ($process) { [void]$process.WaitForExit(5000) }
    Confirm-Check 'Service process exited and released its listener' (
        !(Get-Process -Id $serverPid -ErrorAction SilentlyContinue) -and
        !(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue))
} catch {
    $failure = $_.ToString()
} finally {
    if ($idleClient) { $idleClient.Dispose() }
    if ($http) { $http.Dispose() }
    if ($registration) {
        try {
            $service = Get-Service -Name $name
            if ($service.Status -ne 'Stopped') {
                Stop-Service -Name $name -ErrorAction SilentlyContinue
                $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(5))
            }
            $service.Dispose()
            Invoke-Sc @('delete', $name)
            $checks['Temporary service registration removed'] = $true
        } catch {
            $checks['Temporary service registration removed'] = $false
            if (!$failure) { $failure = $_.ToString() }
        }
    }
    try {
        if ($staged) {
            foreach ($filename in 'hkpd.exe', 'pubring.gpg', 'libcrypto-50.dll') {
                $file = Join-Path $stage $filename
                if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
            }
            Remove-Item -LiteralPath $stage
        }
    } catch {
        if (!$failure) { $failure = $_.ToString() }
    }
    $elapsed = if ($timer) { $timer.ElapsedMilliseconds } else { $null }
    [pscustomobject]@{ Checks = $checks; StopMilliseconds = $elapsed; Error = $failure } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Results -Encoding utf8
}

if ($failure) { exit 1 }
