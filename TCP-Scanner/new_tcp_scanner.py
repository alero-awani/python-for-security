import socket

HOST = '127.0.0.1'
PORT = 65432

def scan_port(target, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)  # 1 second timeout for the connection attempt
    try: 
        s.connect((HOST, PORT))
        status = "open"
    except Exception:
        status = "closed"
    finally:
        s.close()
    return status




def scan_ports(target, ports):
    results = []
    for port in ports:
        status = scan_port(target, port)
        results.append({"port": port, "status": status})
    return results

print(scan_ports(HOST, [21,22,80,65432]))