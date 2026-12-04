param(
    [string]$Synsema = (Join-Path $PSScriptRoot '../../engine/target/debug/synsema.exe')
)

$ErrorActionPreference = 'Stop'
$binary = (Resolve-Path -LiteralPath $Synsema).Path
$dir = Join-Path ([IO.Path]::GetTempPath()) ('synsema-tls-e2e-' + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $dir
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
$listener.Stop()
$key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
$req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=localhost', $key, [Security.Cryptography.HashAlgorithmName]::SHA256)
$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddDays(1))
$pin = [Convert]::ToHexString($key.ExportSubjectPublicKeyInfo()).ToLowerInvariant()
$certFile = Join-Path $dir 'cert.pem'
$keyFile = Join-Path $dir 'key.pem'
$serverFile = Join-Path $dir 'server.syn'
$mintFile = Join-Path $dir 'mint.syn'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'credentials.syn') -Destination $dir
[IO.File]::WriteAllText($mintFile, @'
require random
require sign("ml_dsa_65_keypair.private")
use "./credentials.syn" as credentials
let key be ml_dsa_65_keypair()
let challenge be {"nonce": token(), "expires_at": 1700000060}
let request_shape be {"method": "GET", "target": "/ping", "body_sha256": decode(sha256(bytes("")), "base64url")}
let input be credentials.signing_input("sender", "receiver", challenge, request_shape)
print(json_encode({"public_key": decode(key.public, "base64url"), "nonce": challenge.nonce, "proof": credentials.attach_signature(ml_dsa_65_sign(key.private, input))}))
'@)
$previousAuditDir = $env:SYNSEMA_AUDIT_DIR
try {
    $env:SYNSEMA_AUDIT_DIR = Join-Path $dir 'audit'
    $fixtureOutput = & $binary run $mintFile
    if ($LASTEXITCODE -ne 0) { throw 'Could not mint credential fixture' }
} finally {
    $env:SYNSEMA_AUDIT_DIR = $previousAuditDir
}
$fixture = ($fixtureOutput -join [Environment]::NewLine) | ConvertFrom-Json
$clientFile = Join-Path $dir 'client.syn'
$classicFile = Join-Path $dir 'classic.syn'
[IO.File]::WriteAllText($certFile, $cert.ExportCertificatePem())
[IO.File]::WriteAllText($keyFile, $key.ExportPkcs8PrivateKeyPem())
[IO.File]::WriteAllText($serverFile, @"
require serve($port)
use "./credentials.syn" as credentials

task consume_pending(challenge)
    give state_cas("proof-used", nothing, challenge.nonce)

serve on $port
    bind "127.0.0.1"
    route "GET /ping"
        let pinned be bytes("$($fixture.public_key)", "base64url")
        let expected be {"nonce": "$($fixture.nonce)", "expires_at": 1700000060}
        let request_shape be {"method": "GET", "target": "/ping", "body_sha256": decode(sha256(bytes("")), "base64url")}
        let accepted be credentials.accept_request(request.headers.authorization, pinned, "sender", "receiver", expected, request_shape, 1700000000, consume_pending)
        when not accepted
            give fail(401, "credential rejected")
        give {"message": "ok"}
    route "GET /ws"
        socket
            ws_send(socket, "ok")
"@)
[IO.File]::WriteAllText($clientFile, @"
require net("127.0.0.1")
test "HTTPS and WSS through the hybrid listener"
    let url be "https://127.0.0.1:$port/ping"
    let bad be fetch(url, {"headers": {"authorization": "classic-proof"}, "tls_pin": "$pin", "timeout": 5})
    assert_eq(bad.status, 401)
    let opts be {"headers": {"authorization": "$($fixture.proof)"}, "tls_pin": "$pin", "timeout": 5}
    let response be fetch(url, opts)
    assert_eq(response.status, 200)
    let replayed be fetch(url, opts)
    assert_eq(replayed.status, 401)
    let connection be ws_connect("wss://127.0.0.1:$port/ws", {}, {"tls_pin": "$pin"})
    let message be ws_recv(connection, 5)
    assert_eq(message.data, "ok")
    ws_close(connection)
"@)
[IO.File]::WriteAllText($classicFile, @"
require net("127.0.0.1")
test "the strict listener rejects a classical handshake"
    let response be fetch("https://127.0.0.1:$port/ping", {"tls_pin": "$pin", "timeout": 5})
    assert_eq(response.status, 0)
    assert_eq(error of response == nothing, false)
"@)
$serverError = Join-Path $dir 'server.err'
$serverOutput = Join-Path $dir 'server.out'
$clientLog = Join-Path $dir 'client.log'
$classicLog = Join-Path $dir 'classic.log'
$previousPolicy = $env:SYNSEMA_TLS_KX
$previousAuth = $env:SYNSEMA_TLS_AUTH
$previousLog = $env:SYNSEMA_TLS_LOG_NEGOTIATION
$proc = $null
$windowOptions = if ($IsWindows) { @{ WindowStyle = 'Hidden' } } else { @{} }
try {
  $env:SYNSEMA_TLS_KX = 'require-hybrid'
  $env:SYNSEMA_TLS_AUTH = 'default'
  $env:SYNSEMA_TLS_LOG_NEGOTIATION = '1'
  $proc = Start-Process -FilePath $binary -ArgumentList @('serve',('"{0}"' -f $serverFile),'--tls-cert',('"{0}"' -f $certFile),'--tls-key',('"{0}"' -f $keyFile)) -RedirectStandardError $serverError -RedirectStandardOutput $serverOutput -PassThru @windowOptions
  $ready = $false
  foreach ($attempt in 1..30) {
    if ($proc.HasExited) { throw 'TLS server exited' }
    $socket = [Net.Sockets.TcpClient]::new()
    try { $socket.Connect('127.0.0.1', $port); $ready = $true; break } catch { Start-Sleep -Milliseconds 200 } finally { $socket.Dispose() }
  }
  if (!$ready) { throw 'TLS server did not listen' }
  & $binary test $clientFile *> $clientLog
  if ($LASTEXITCODE -ne 0) { throw 'hybrid client failed' }
  $output = [IO.File]::ReadAllText($clientLog)
  foreach ($role in @('HTTPS client','WSS client')) { if (!$output.Contains("[TLS $role] TLSv1_3 X25519MLKEM768")) { throw "missing negotiated hybrid group for $role" } }
  $env:SYNSEMA_TLS_KX = 'classic'
  & $binary test $classicFile *> $classicLog
  if ($LASTEXITCODE -ne 0) { throw 'the strict listener did not reject the classical connection as expected' }
  'PASS hybrid HTTPS/WSS, ML-DSA authentication, replay rejection, and classical TLS rejection'
} catch {
  "Probe logs: $dir"
  foreach ($log in @($serverError,$serverOutput,$clientLog,$classicLog)) { if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 5 } }
  throw
} finally {
  if ($proc -and !$proc.HasExited) { Stop-Process -Id $proc.Id }
  $env:SYNSEMA_TLS_KX = $previousPolicy
  $env:SYNSEMA_TLS_AUTH = $previousAuth
  $env:SYNSEMA_TLS_LOG_NEGOTIATION = $previousLog
  $cert.Dispose()
  $key.Dispose()
}
