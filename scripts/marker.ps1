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
    try {
        # Bounded accept, so a client that never shows up leaves the job finished rather than parked
        # in AcceptTcpClient with the listener still holding the port.
        $ar = $l.BeginAcceptTcpClient($null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(30000)) { throw "no client connected within 30 s" }
        $c = $l.EndAcceptTcpClient($ar)
        try {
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
            "server received $got"
        } finally { $c.Close() }
    } finally { $l.Stop() }
}

try {
    # Wait for the listener rather than guessing how long `Start-Job` takes: the fixed sleep was both
    # a stall on a fast machine and a refused connection on a loaded one.
    $deadline = (Get-Date).AddSeconds(20)
    $c = $null
    while ($true) {
        try {
            $c = [System.Net.Sockets.TcpClient]::new()
            $c.NoDelay = $true
            $c.Connect([System.Net.IPAddress]::Loopback, $port)
            break
        } catch {
            $c.Close()
            $c = $null
            if ((Get-Date) -ge $deadline) { throw "listener on port $port never started" }
            Start-Sleep -Milliseconds 200
        }
    }
    $st = $c.GetStream()
    $st.Write($big, 0, $sendLen)
    $st.Flush()
    Start-Sleep -Milliseconds 800
    $st.ReadTimeout = 3000
    $rbuf = New-Object byte[] 65536
    $total = 0
    while ($total -lt $backLen) {
        try { $n = $st.Read($rbuf, 0, $rbuf.Length) } catch { break }
        if ($n -le 0) { break }
        $total += $n
    }
    Write-Host "client received $total"
} finally {
    if ($c) { $c.Close() }
    Wait-Job $job -Timeout 10 | Out-Null
    Receive-Job $job
    Remove-Job $job -Force
}
