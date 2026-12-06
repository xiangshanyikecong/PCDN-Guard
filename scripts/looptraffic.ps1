$ErrorActionPreference = "Stop"
$port = 19999
$payload = New-Object byte[] 1048576
for ($i = 0; $i -lt $payload.Length; $i++) { $payload[$i] = 0xAB }

$job = Start-Job -ArgumentList $port -ScriptBlock {
    param($p)
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $p)
    $l.Start()
    $c = $l.AcceptTcpClient()
    $s = $c.GetStream()
    $buf = New-Object byte[] 65536
    $got = 0
    while ($got -lt 1048576) { $n = $s.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $got += $n }
    $s.Write($buf, 0, 0) | Out-Null
    $sent = 0
    while ($sent -lt 524288) { $s.Write($buf, 0, $buf.Length); $sent += $buf.Length }
    Start-Sleep -Milliseconds 400
    $c.Close(); $l.Stop()
}

Start-Sleep -Milliseconds 1500
$c = [System.Net.Sockets.TcpClient]::new()
$c.Connect([System.Net.IPAddress]::Loopback, $port)
$st = $c.GetStream()
$off = 0
while ($off -lt $payload.Length) {
    $n = [Math]::Min(65536, $payload.Length - $off)
    $st.Write($payload, $off, $n)
    $off += $n
    Start-Sleep -Milliseconds 120
}
$rbuf = New-Object byte[] 65536
$total = 0
while ($true) {
    $r = $st.ReadTimeout = 3000
    try { $n = $st.Read($rbuf, 0, $rbuf.Length) } catch { break }
    if ($n -le 0) { break }
    $total += $n
    if ($total -ge 524288) { break }
}
Write-Host "client received $total"
$c.Close()
Wait-Job $job | Out-Null
Receive-Job $job
Remove-Job $job -Force
