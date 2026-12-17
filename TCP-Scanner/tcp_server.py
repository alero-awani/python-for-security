import socket

HOST = '127.0.0.1'  # Localhost
PORT = 65432        # Port to listen on

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
# Allow restarting the server right away on the same port
# (otherwise you can get "Address already in use" for a short time).
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((HOST, PORT))
s.listen()
print(f"Server listening on {HOST}:{PORT}")
try:
    while True:
        conn, addr = s.accept()
        print('Connected by', addr)
        try:
            banner = "Welcome to the TCP Echo Server! v1.0.0\n".encode()
            conn.sendall(banner)
            while True:
                data = conn.recv(1024)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            # A scanner connects and disconnects immediately, so sending the
            # banner can fail (broken pipe / connection reset). Ignore it and
            # keep serving other clients instead of crashing.
            pass
        finally:
            conn.close()  # Close only this client's connection
except KeyboardInterrupt:
    print("\nServer stopped")
finally:
    # Fix: the listening socket is closed only once, when the server stops,
    # not after every client (that caused "Bad file descriptor").
    s.close()
