$ErrorActionPreference = "Stop"
$port = 19999
$payload = New-Object byte[] 1048576
for ($i = 0; $i -lt $payload.Length; $i++) { $payload[$i] = 0xAB }

$job = Start-Job -ArgumentList $port -ScriptBlock {
    param($p)
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $p)
    $l.Start()
    try {
        # Bounded accept: `Stop()` below releases the pending call, so a client that never arrives
        # leaves the job finished instead of parked in AcceptTcpClient until the machine reboots.
        $ar = $l.BeginAcceptTcpClient($null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(30000)) { throw "no client connected within 30 s" }
        $c = $l.EndAcceptTcpClient($ar)
        try {
            $s = $c.GetStream()
            $buf = New-Object byte[] 65536
            $got = 0
            while ($got -lt 1048576) { $n = $s.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $got += $n }
            $sent = 0
            while ($sent -lt 524288) { $s.Write($buf, 0, $buf.Length); $sent += $buf.Length }
            Start-Sleep -Milliseconds 400
            "server received $got, sent $sent"
        } finally { $c.Close() }
    } finally { $l.Stop() }
}

try {
    # Wait for the listener instead of sleeping a fixed 1.5 s: on a loaded machine that guess is
    # either wasted window time or a connection refused, and the refusal blames the client.
    $deadline = (Get-Date).AddSeconds(20)
    $c = $null
    while ($true) {
        try {
            $c = [System.Net.Sockets.TcpClient]::new()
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
    $off = 0
    while ($off -lt $payload.Length) {
        $n = [Math]::Min(65536, $payload.Length - $off)
        $st.Write($payload, $off, $n)
        $off += $n
        Start-Sleep -Milliseconds 120
    }
    $st.ReadTimeout = 3000
    $rbuf = New-Object byte[] 65536
    $total = 0
    while ($true) {
        try { $n = $st.Read($rbuf, 0, $rbuf.Length) } catch { break }
        if ($n -le 0) { break }
        $total += $n
        if ($total -ge 524288) { break }
    }
    Write-Host "client received $total"
} finally {
    if ($c) { $c.Close() }
    # A job stuck in accept has nothing left to say once the client is gone; wait briefly, read
    # whatever it produced, then force it down so a failure cannot leak a blocked job.
    Wait-Job $job -Timeout 10 | Out-Null
    Receive-Job $job
    Remove-Job $job -Force
}
