$ErrorActionPreference = "Stop"
$port = 31337
$sendLen = 40000
$backLen = 7000
$big = New-Object byte[] $sendLen
for ($i = 0; $i -lt $big.Length; $i++) { $big[$i] = 0xCD }
$small = New-Object byte[] $backLen
for ($i = 0; $i -lt $small.Length; $i++) { $small[$i] = 0xEF }

$job = Start-Job -ArgumentList $port, $backLen, $sendLen -ScriptBlock {
    param($p, $back, $want)
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $p)
    $l.Start()
    $c = $l.AcceptTcpClient()
    $s = $c.GetStream()
    $buf = New-Object byte[] 65536
    $got = 0
    while ($got -lt $want) {
        $n = $s.Read($buf, 0, $buf.Length)
        if ($n -le 0) { break }
        $got += $n
    }
    $payload = New-Object byte[] $back
    $s.Write($payload, 0, $back)
    Start-Sleep -Milliseconds 600
    $c.Close(); $l.Stop()
    "server received $got"
}

Start-Sleep -Milliseconds 1500
$c = [System.Net.Sockets.TcpClient]::new()
$c.NoDelay = $true
$c.Connect([System.Net.IPAddress]::Loopback, $port)
$st = $c.GetStream()
$st.Write($big, 0, $sendLen)
$st.Flush()
Start-Sleep -Milliseconds 800
$rbuf = New-Object byte[] 65536
$total = 0
while ($total -lt $backLen) {
    $n = $st.Read($rbuf, 0, $rbuf.Length)
    if ($n -le 0) { break }
    $total += $n
}
Write-Host "client received $total"
Start-Sleep -Milliseconds 300
$c.Close()
Wait-Job $job | Out-Null
Receive-Job $job
Remove-Job $job -Force
