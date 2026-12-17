# TCP-Scanner

A **TCP port scanner** built from raw Python sockets, together with a small
echo server and client used to test it locally.

The scanner determines whether a port is open purely from whether the TCP
three‑way handshake completes:

- `connect()` succeeds → **open**
- any exception (`ConnectionRefusedError`, `socket.timeout`, `OSError`) → **closed**

A per‑connection timeout (`settimeout(1)`) keeps the scan fast even when a
firewall silently drops packets.

## Run

```bash
# Scan the built-in target (set MY_IP in the file)
python3 tcp_scanner.py

# Scan a specific host
python3 tcp_scanner.py 127.0.0.1

# Scan a host plus extra ports
python3 tcp_scanner.py 127.0.0.1 65432
```

To test against the local echo server, run the server in one terminal and the
scanner in another:

```bash
python3 tcp_server.py          # terminal 1
python3 tcp_scanner.py 127.0.0.1 65432   # terminal 2
```

## Files

| File | Description |
|------|-------------|
| `tcp_scanner.py` | The main scanner (10 common ports + CLI arguments). |
| `tcp_server.py` | A simple TCP echo server used as a test target. |
| `tcp_client.py` | The original client snippet the scanner was built from. |
| `new_tcp_scanner.py` | A compact, early version of the scanning function. |
| `scan_output.txt` | Example output from scanning a public IP. |
| `report.md` | Write‑up: approach, testing, challenges and findings. |

See [`report.md`](./report.md) for the full discussion, including why a public
IP reports every port as closed (firewall) versus a local scan that reveals an
open SSH port.
