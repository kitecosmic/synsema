param(
    [string]$Synsema
)

$ErrorActionPreference = 'Stop'
if (!$Synsema) {
    $name = if ($IsWindows) { 'synsema.exe' } else { 'synsema' }
    $Synsema = Join-Path $PSScriptRoot "../engine/target/debug/$name"
}
$bin = (Resolve-Path -LiteralPath $Synsema).Path
$dir = Join-Path ([IO.Path]::GetTempPath()) ('synsema-attested-ml-dsa-' + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $dir
$environment = @{
    SYNSEMA_ATTEST = 'mock'
    SYNSEMA_TLS_AUTH = 'default'
    SYNSEMA_TLS_KX = 'classic'
    SYNSEMA_RECEIPT_SIGNER_KEY_FILE = $null
}
$previous = @{}
foreach ($item in $environment.Keys) {
    $previous[$item] = [Environment]::GetEnvironmentVariable($item, 'Process')
}
$server = Join-Path $dir 'server.syn'
[IO.File]::WriteAllText($server, @'
require serve
serve on 9443
    bind "127.0.0.1"
    route "GET /ping"
        give {"ok": true}
'@)
$private = Join-Path $dir 'auditor.key'
$cliLog = Join-Path $dir 'cli.err'
function Invoke-Cli($expected, [string[]]$arguments) {
    $value = & $bin @arguments 2> $cliLog
    if ($LASTEXITCODE -ne $expected) {
        Get-Content -LiteralPath $cliLog -Tail 7
        throw "Expected $expected; got $LASTEXITCODE for $($arguments[0])"
    }
    return ($value -join "`n")
}
$public = (Invoke-Cli 0 @('receipt','keygen','--hybrid','--out',$private) | ConvertFrom-Json).public
$programHash = (Invoke-Cli 0 @('code','sha',$server)).Trim()
$policy = Join-Path $dir 'policy.json'
$expired = Join-Path $dir 'expired.json'
[IO.File]::WriteAllText($policy, (@{program_sha=$programHash; formats=@('mock')} | ConvertTo-Json -Compress))
[IO.File]::WriteAllText($expired, (@{program_sha=$programHash; formats=@('mock'); now=[long]4102444800} | ConvertTo-Json -Compress))
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()
$windowOptions = if ($IsWindows) { @{ WindowStyle = 'Hidden' } } else { @{} }
function Start-Attested($name) {
    $socket = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $socket.Start()
    $port = $socket.LocalEndpoint.Port
    $socket.Stop()
    $out = Join-Path $dir "$name.out"
    $err = Join-Path $dir "$name.err"
    $receipts = Join-Path $dir "$name.jsonl"
    $identity = Join-Path $dir "$name.identity.json"
    $proc = Start-Process -FilePath $bin -ArgumentList @('serve','--attested','--port',$port,'--auditor',$public,'--receipt',('"{0}"' -f $receipts),('"{0}"' -f $server)) -RedirectStandardOutput $out -RedirectStandardError $err -PassThru @windowOptions
    $processes.Add($proc)
    $url="https://127.0.0.1:$port"
    $ready=$false
    foreach ($step in 1..30) {
        if ($proc.HasExited) { throw "server $name exited before listening" }
        try {
            # This is the public mock evidence. The CLI verifies the evidence and the
            # client below independently verifies the same identity over TLS.
            $evidence = (Invoke-WebRequest -Uri "$url/.well-known/attestation" -SkipCertificateCheck -TimeoutSec 2).Content
            $ready = $true
            break
        } catch { Start-Sleep -Milliseconds 200 }
    }
    if (!$ready) { throw "mock server $name did not respond" }
    [IO.File]::WriteAllText($identity,$evidence)
    $document = $evidence | ConvertFrom-Json
    if ($document.program_sha -ne $programHash -or !$document.config.receipt_signer.StartsWith('mldsa65:')) { throw 'server identity does not bind the expected program and signer' }
    $client = Join-Path $dir "$name-client.test.syn"
    [IO.File]::WriteAllText($client, @"
require net("127.0.0.1")
test "fetch over a verified attested TLS connection"
    let reply be fetch("$url/ping", {"timeout": 5, "attested": {"program_sha": "$programHash", "formats": ["mock"]}})
    assert_eq(reply.status, 200)
"@)
    $null=Invoke-Cli 0 @('test',$client)
    return @{receipts=$receipts; identity=$identity}
}
try {
    foreach ($item in $environment.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($item.Key, $item.Value, 'Process')
    }
    $first=Start-Attested 'first'
    $second=Start-Attested 'second'
    $null=Invoke-Cli 0 @('receipt','verify',$first.receipts,'--attestation',$first.identity,'--attest-policy',$policy)
    $opened=Invoke-Cli 0 @('receipt','open',$first.receipts,'--key',("@{0}" -f $private),'--line','1','--attestation',$first.identity,'--attest-policy',$policy)
    if (($opened | ConvertFrom-Json).header.run_key.identity -ne 'attested') { throw 'opened receipt was not attested' }
    $null=Invoke-Cli 1 @('receipt','verify',$first.receipts,'--attestation',$second.identity,'--attest-policy',$policy)
    $null=Invoke-Cli 1 @('receipt','verify',$first.receipts,'--attestation',$first.identity,'--attest-policy',$expired)
    'PASS real local HTTPS processes with mock evidence: online attested fetch, offline receipt verify/open, second-instance rejection, and evidence expiration'
} catch {
    "Probe logs: $dir"
    foreach ($logName in @('first.err','second.err','cli.err')) {
        $p=Join-Path $dir $logName
        if (Test-Path -LiteralPath $p) { Get-Content -LiteralPath $p -Tail 5 }
    }
    throw
} finally {
    foreach ($proc in $processes) { if (!$proc.HasExited) { Stop-Process -Id $proc.Id } }
    foreach ($item in $previous.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($item.Key, $item.Value, 'Process')
    }
}
