"""
P1 - TCP Scanner

Built from the original TCP client snippet. Instead of reading the server's
banner, we only try to connect to each port:
  - connection succeeds   -> the port is "open"
  - an exception is raised -> the port is "closed"

Usage:
    python3 tcp_scanner.py              # scans MY_IP (set below)
    python3 tcp_scanner.py 127.0.0.1    # scans the address given on the command line
    python3 tcp_scanner.py 127.0.0.1 65432   # also scans extra port(s) 65432
"""

import socket  # Python's built-in networking library
import sys     # Used to read the optional target from the command line

# My public IP address (found by searching "What is my IP" in a browser).
MY_IP = "163.5.3.41"

# The list of 10 common ports to scan.
PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3389]

# Name of the service usually running on each port, only used to make the
# printed output easier to read.
SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3389: "RDP",
    65432: "EchoSrv",  # our own tcp_server.py (only scanned if given as extra port)
}

# Max number of seconds to wait for one connection attempt. Without a timeout,
# a port protected by a firewall that silently drops packets can make
# connect() hang for a long time.
TIMEOUT = 1


# -----------------------------------------------------------------------------
# Part 1: check if a single port is open
# -----------------------------------------------------------------------------
def scan_port(target, port):
    """Try a TCP connection to target:port and return "open" or "closed"."""
    # Create a TCP socket: AF_INET = IPv4, SOCK_STREAM = TCP.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    try:
        # connect() performs the TCP three-way handshake (SYN, SYN-ACK, ACK).
        # If it returns without error, something is listening on that port.
        # We don't call recv(): we only need to know if the connection works.
        s.connect((target, port))
        status = "open"
    except Exception:
        # Any failure counts as closed:
        #   ConnectionRefusedError -> nothing is listening on the port
        #   socket.timeout         -> no answer (often a firewall)
        #   OSError                -> host or network unreachable
        status = "closed"
    finally:
        # Always close the socket, whether the connection worked or not,
        # so we don't leak file descriptors.
        s.close()
    return status


# -----------------------------------------------------------------------------
# Part 2: check a list of ports
# -----------------------------------------------------------------------------
def scan_ports(target, ports):
    """Scan every port in `ports` and return a list of {port, status} dicts."""
    results = []
    for port in ports:
        # Use the Part 1 function to check each port one by one.
        status = scan_port(target, port)
        # Store the result in the required format: {"port": 21, "status": "closed"}
        results.append({"port": port, "status": status})
    return results


# -----------------------------------------------------------------------------
# Part 3: run the scan and print the results
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    # Use the address given on the command line if there is one, otherwise MY_IP.
    target = sys.argv[1] if len(sys.argv) > 1 else MY_IP

    # Any numbers given after the address are extra ports, added to the
    # default list (e.g. 65432 to also check our own tcp_server.py).
    extra_ports = [int(p) for p in sys.argv[2:] if int(p) not in PORTS]
    ports = PORTS + extra_ports

    print(f"Scanning {target} ({len(ports)} ports)...\n")

    # Call the Part 2 function with the target and the list of port numbers.
    results = scan_ports(target, ports)

    # Print a readable table: port number, service name, status.
    print(f"{'PORT':<8}{'SERVICE':<10}STATUS")
    print("-" * 26)
    for result in results:
        service = SERVICES.get(result["port"], "unknown")
        print(f"{result['port']:<8}{service:<10}{result['status']}")

    # Summary line.
    open_count = sum(1 for r in results if r["status"] == "open")
    print(f"\n{open_count} open, {len(results) - open_count} closed")
