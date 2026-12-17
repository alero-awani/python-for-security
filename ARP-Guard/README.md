# ARP-Guard

A lightweight **ARP‑spoofing / man‑in‑the‑middle detector**.

It passively sniffs ARP traffic on the local network and keeps a cache of which
MAC address claims each IP. If an IP is suddenly claimed by a *different* MAC,
or a single MAC starts claiming several IPs, it prints a warning — the classic
signature of an ARP poisoning attack.

## How it works

- Uses [Scapy](https://scapy.net/) to sniff ARP packets off the network card.
- Only inspects ARP **replies** (`op == 2`, "is‑at"), which are the packets that
  assert an IP → MAC binding.
- Maintains `arp_cache`, mapping each IP to the **list** of MACs that have
  claimed it. A second MAC appearing for an IP raises an alert.

## Run

Sniffing requires administrator privileges:

```bash
pip install scapy
sudo python3 arp_guard.py
```

## Files

| File | Description |
|------|-------------|
| `arp_guard.py` | The detector. |
| `test_arp_guard.py` | Unit tests covering normal traffic, spoofing and edge cases. |
| `arp_test_output.txt` | Captured output from a test run. |

## Tests

```bash
python3 test_arp_guard.py
```
