"""
ARP Guard

Listens to ARP traffic on the network and keeps track of which MAC address
claims each IP address. If an IP is suddenly claimed by a different MAC, or a
MAC claims several IPs, it prints a warning: this is the sign of an ARP
spoofing / man-in-the-middle attack.

Run (sniffing needs admin rights):
    sudo venv/bin/python arp_guard.py
"""

# sniff: captures packets from the network card
# ARP:   Scapy's ARP layer, used to detect ARP packets and read their fields
from scapy.all import sniff, ARP

# ARP cache: remembers every IP -> MAC mapping we have seen.
#   key   = IP address (string), e.g. "192.168.1.1"
#   value = LIST of MAC addresses (strings) that claimed this IP
# The value is a list because an attacker can claim an IP that already
# belongs to someone else, so one IP can end up with several MACs.
arp_cache = {}


def process_arp_packet(packet):
    """Called by sniff() for every captured packet."""

    # Only ARP "is-at" packets (replies, op == 2) tell us which MAC owns an IP.
    # "who-has" requests (op == 1) are just questions, so we ignore them.
    # haslayer() is checked first: packet[ARP] would fail on a non-ARP packet.
    if not packet.haslayer(ARP) or packet[ARP].op != 2:
        return

    # The reply says: "src_ip is at src_mac".
    src_ip = packet[ARP].psrc    # sender's IP address (protocol source)
    src_mac = packet[ARP].hwsrc  # sender's MAC address (hardware source)

    # Edge case: same IP and same MAC as before. This is a normal repeated
    # reply (devices answer ARP all the time): nothing suspicious, and we
    # don't add the MAC again, so the list has no duplicates.
    if src_ip in arp_cache and src_mac in arp_cache[src_ip]:
        return

    # Edge case: the same MAC claiming several IPs. An attacker uses one MAC
    # to pretend to be the gateway AND keeps answering for its own IP.
    # (Not always an attack: a router with several IPs can do this too.)
    for ip, macs in arp_cache.items():
        if ip != src_ip and src_mac in macs:
            print(f"[WARNING] {src_mac} is claiming {src_ip} but was already seen for {ip}")

    if src_ip in arp_cache:
        # Same IP but a NEW MAC: two devices claim the same IP.
        # Possible ARP spoofing. We can't tell which one is the real owner,
        # so we warn and keep both.
        print(f"[WARNING] {src_ip} already seen with MAC(s) {arp_cache[src_ip]}, now claimed by {src_mac}")
        arp_cache[src_ip].append(src_mac)
    else:
        # First time we see this IP: create its entry with a new list.
        arp_cache[src_ip] = [src_mac]
        print(f"[NEW] {src_ip} is at {src_mac}")


# Only start sniffing when the file is run directly, not when it's imported
# (this lets us import process_arp_packet to test it with fake packets).
if __name__ == "__main__":
    print("ARP Guard running... (Ctrl+C to stop)")
    # filter="arp":  only capture ARP packets (filtered by the OS, fast)
    # prn=...:       call process_arp_packet for every captured packet
    # store=0:       don't keep packets in memory, so it can run for hours
    sniff(filter="arp", prn=process_arp_packet, store=0)
