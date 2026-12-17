# Python for Security

A collection of offensive- and defensive-security tools I built in Python as
part of EPITA's *Python for Security* coursework. Each project is
self-contained in its own folder, with its own README, source code, tests and
sample output.

> **Educational use only.** These tools were written to learn network and
> cryptography fundamentals. Only run them against machines and networks you
> own or are explicitly authorised to test.

## Projects

| Project | Area | What it does |
|---------|------|--------------|
| [ARP-Guard](./ARP-Guard) | Defensive / network | Sniffs ARP traffic and detects ARP‑spoofing (man‑in‑the‑middle) attacks in real time. |
| [TCP-Scanner](./TCP-Scanner) | Offensive / network | A TCP port scanner built from raw sockets, plus a companion echo server and client. |
| [MD5-BruteForce](./MD5-BruteForce) | Cryptography | A salted‑MD5 dictionary attack that recovers weak passwords from their hashes. |
| [Password-Cracking](./Password-Cracking) | Cryptography | A dictionary attack against Unix `crypt()` password hashes. |
| [Hybrid-Encryption](./Hybrid-Encryption) | Cryptography | A hybrid AES‑256 + RSA file‑encryption tool (a ransomware simulation) and its matching decryptor. |

## Skills demonstrated

- **Networking:** raw sockets, TCP three‑way handshake, port scanning, ARP, packet sniffing with Scapy.
- **Cryptography:** MD5 and Unix `crypt()` hashing, salting, AES‑256 (EAX mode), RSA (PKCS1\_OAEP), hybrid encryption.
- **Security concepts:** man‑in‑the‑middle detection, dictionary attacks, firewalls vs. closed ports, key management.
- **Engineering:** clean, documented code, unit tests, command‑line interfaces and reproducible sample output.

## Tech stack

- Python 3
- [Scapy](https://scapy.net/) — ARP sniffing (ARP-Guard)
- [PyCryptodome](https://pycryptodome.readthedocs.io/) — AES/RSA (Hybrid-Encryption)
- Standard library only for the remaining projects (`socket`, `hashlib`, `crypt`)

## Getting started

Each project folder has its own README with exact run instructions. In general:

```bash
git clone https://github.com/alero-awani/python-for-security.git
cd python-for-security

# Create a virtual environment for the projects that need third-party packages
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

`requirements.txt` covers the two projects with external dependencies
(ARP-Guard and Hybrid-Encryption); the others run on the standard library.
