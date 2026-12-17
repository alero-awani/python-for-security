# P1 – TCP Scanner: Report

## Approach

I copied the provided TCP client snippet (`tcp_client.py`) into a new file, `tcp_scanner.py`, and removed the `recv()` and `print()` lines. A port scanner only needs to know whether the TCP three-way handshake completes; it does not need to read the server's banner.

For Part 1, the `connect()` call sits in a `try/except/finally` block inside the function `scan_port(target, port)`. If `connect()` succeeds, the function returns `"open"`. If any exception is raised, it returns `"closed"`: `ConnectionRefusedError` (nothing listening), `socket.timeout` (no answer) or `OSError` (host unreachable). The `finally` clause always closes the socket.

For Part 2, the function `scan_ports(target, ports)` loops over a list of ports, calls `scan_port` for each one and returns a list of dictionaries in the required format: `[{"port": 21, "status": "closed"}, ...]`.

For Part 3, the program scans 10 common ports on my public IP (21 FTP, 22 SSH, 23 Telnet, 25 SMTP, 53 DNS, 80 HTTP, 110 POP3, 143 IMAP, 443 HTTPS, 3389 RDP). It prints a table showing each port, its usual service and its status. Another address can be given on the command line, and any numbers after it are scanned as extra ports.

## Testing

Before the real scan, I tested the scanner against `tcp_server.py` on `127.0.0.1` by running `python3 tcp_scanner.py 127.0.0.1 65432`. Port 65432 was reported as open while the server was running and as closed after I stopped it, which confirmed that the open/closed logic works.

## Challenges

**Timeouts and firewalls.** Without a timeout, `connect()` can hang for a long time on a port protected by a firewall, so I added `settimeout(1)`. This turned out to matter: on my public IP (163.5.3.41), all 10 ports were reported closed, and the scan took about 10 seconds, one full timeout per port. The connections were not being refused; the packets were silently dropped by a firewall. This is expected, because a public IP belongs to the network's router or firewall, not to my laptop. My scanner also cannot tell a truly closed port (refused) from a filtered one (timeout), since both count as "closed"; a tool like nmap reports these separately.

**A bug in the provided server.** The provided `tcp_server.py` called `s.close()` on its listening socket inside the `while` loop, so it crashed with "Bad file descriptor" after its first client. I fixed it by closing the listening socket only once, when the server stops. I also made it ignore the errors caused by a scanner connecting and then disconnecting immediately, so it keeps running between scans.

**Local services versus internet exposure.** The local scan of `127.0.0.1` showed port 22 (SSH) as open, because Remote Login is enabled on my Mac. The same port was closed on my public IP. This shows that a service running on my laptop is not automatically reachable from the internet.

## Scan output

Scan of my public IP (`python3 tcp_scanner.py`):

```
Scanning 163.5.3.41 (10 ports)...

PORT    SERVICE   STATUS
--------------------------
21      FTP       closed
22      SSH       closed
23      Telnet    closed
25      SMTP      closed
53      DNS       closed
80      HTTP      closed
110     POP3      closed
143     IMAP      closed
443     HTTPS     closed
3389    RDP       closed

0 open, 10 closed
```

Scan of my own machine with the server running (`python3 tcp_scanner.py 127.0.0.1 65432`):

```
Scanning 127.0.0.1 (11 ports)...

PORT    SERVICE   STATUS
--------------------------
21      FTP       closed
22      SSH       open
23      Telnet    closed
25      SMTP      closed
53      DNS       closed
80      HTTP      closed
110     POP3      closed
143     IMAP      closed
443     HTTPS     closed
3389    RDP       closed
65432   EchoSrv   open

2 open, 9 closed
```
