# Real check of `blueid-connect install` as a Windows service (docs/00 D50). Run elevated:
#   Start-Process pwsh -Verb RunAs -Wait -ArgumentList '-NoProfile','-File','scripts\dev-connect-service-check.ps1','-Log','<file>'
# Publishes Connect into "C:\Program Files\BlueID Connect Check" (a path with spaces), installs it, starts it, checks the account,
# the start type, recovery, the key ACL, the Event Log, then stops and uninstalls it and removes the folder. The agent points at an
# unreachable LDAP server: each sync fails and is logged, the service keeps running (BUG-112).
param([string]$Log = "$PSScriptRoot\..\.cache\connect-service-check.log")
$ErrorActionPreference = 'Stop'
$name = 'blueid-connect-check'
$dir = 'C:\Program Files\BlueID Connect Check'
$results = New-Object System.Collections.Generic.List[string]
function Expect([string]$label, [bool]$ok, [string]$detail = '') {
    $line = ($(if ($ok) { 'PASS ' } else { 'FAIL ' })) + $label + $(if ($detail) { "  ($detail)" } else { '' })
    $results.Add($line)
}

try {
    $root = Resolve-Path "$PSScriptRoot\.."
    dotnet publish "$root\src\BlueID.Connect" -c Release -r win-x64 --self-contained false -o $dir | Out-Null
    $exe = Join-Path $dir 'blueid-connect.exe'
    $settings = @{
        BlueId = @{ Issuer = 'https://id.unreachable.invalid'; TenantId = [guid]::NewGuid(); ClientId = [guid]::NewGuid(); KeyFile = 'agent.pem' }
        Ldap   = @{ Host = '127.0.0.1'; Port = 1; BindDn = 'cn=x'; UserBase = 'dc=x'; GroupBase = 'dc=x' }
        Sync   = @{ IntervalSeconds = 5 }
    }
    $settings | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $dir 'appsettings.json') -Encoding utf8
    Push-Location $dir
    & $exe keygen agent.pem | Out-Null
    Pop-Location

    Push-Location $env:TEMP   # install from another folder: the relative key path is still the program folder's
    $out = & $exe install --name $name 2>&1 | Out-String
    Pop-Location
    Expect 'install succeeds' ($LASTEXITCODE -eq 0) ($out -split "`n")[0].Trim()

    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
    Expect 'runs as its virtual account' ($svc.StartName -eq "NT SERVICE\$name") $svc.StartName
    Expect 'automatic (delayed) start' ($svc.StartMode -eq 'Auto' -and $svc.DelayedAutoStart) "$($svc.StartMode) delayed=$($svc.DelayedAutoStart)"
    Expect 'binary path quoted, service named' ($svc.PathName -eq "`"$exe`" run --name $name") $svc.PathName
    $failure = sc.exe qfailure $name | Out-String
    Expect 'restarts on failure' ($failure -match 'RESTART -- Delay = 60000') ''
    $acl = (Get-Acl (Join-Path $dir 'agent.pem')).Access | Where-Object { $_.IdentityReference -eq "NT SERVICE\$name" }
    Expect 'key readable by the service account' ($null -ne $acl -and ($acl.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Read)) "$($acl.FileSystemRights)"
    $usersOnKey = (Get-Acl (Join-Path $dir 'agent.pem')).Access | Where-Object { $_.IdentityReference -match 'Users|Everyone' }
    Expect 'key not readable by other users' ($null -eq $usersOnKey) ''

    $since = Get-Date
    sc.exe start $name | Out-Null
    Start-Sleep -Seconds 12
    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
    Expect 'service running' ($svc.State -eq 'Running') $svc.State
    # The first log line comes when the LDAP connection fails (Windows retries a refused connection for a while): wait up to 90 s.
    $deadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Seconds 3
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $name; StartTime = $since } -ErrorAction SilentlyContinue
    } while (@($events).Count -eq 0 -and (Get-Date) -lt $deadline)
    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
    $syncFailed = @($events | Where-Object { $_.Message -match 'Sync failed' }).Count
    Expect 'sync failures in the Event Log, service still running' ($syncFailed -gt 0 -and $svc.State -eq 'Running') "$syncFailed of $(@($events).Count) events"
    $state = Join-Path $env:ProgramData "BlueID Connect\$name"
    Expect 'state folder created' (Test-Path $state) $state
    $writeRule = (Get-Acl $dir).Access | Where-Object { $_.IdentityReference -eq "NT SERVICE\$name" }
    Expect 'no rights granted on the program folder' ($null -eq $writeRule) ''

    $t = Get-Date
    sc.exe stop $name | Out-Null
    do { Start-Sleep -Milliseconds 500; $svc = Get-CimInstance Win32_Service -Filter "Name='$name'" } while ($svc.State -ne 'Stopped' -and ((Get-Date) - $t).TotalSeconds -lt 30)
    Expect 'stops cleanly' ($svc.State -eq 'Stopped' -and $svc.ExitCode -eq 0) "state=$($svc.State) exit=$($svc.ExitCode) $([int]((Get-Date) - $t).TotalSeconds)s"

    $out = & $exe uninstall --name $name 2>&1 | Out-String
    Expect 'uninstall removes the service' ($LASTEXITCODE -eq 0 -and $null -eq (Get-CimInstance Win32_Service -Filter "Name='$name'")) ($out -split "`n")[0].Trim()
}
catch {
    $results.Add("ERROR $($_.Exception.Message)")
}
finally {
    if (Get-CimInstance Win32_Service -Filter "Name='$name'") { sc.exe stop $name | Out-Null; Start-Sleep 2; sc.exe delete $name | Out-Null }
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force (Join-Path $env:ProgramData "BlueID Connect\$name") -ErrorAction SilentlyContinue
    $failed = @($results | Where-Object { $_ -notmatch '^PASS' }).Count
    $results.Add("$($results.Count - $failed)/$($results.Count) PASS")
    New-Item -ItemType Directory -Force (Split-Path $Log) | Out-Null
    $results | Set-Content $Log -Encoding utf8
}
