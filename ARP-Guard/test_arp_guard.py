"""
Tests for arp_guard.py

All packets here are built in memory with Scapy and passed directly to
process_arp_packet(): nothing is sent on the network and no sudo is needed.

Run:
    venv/bin/python -m unittest test_arp_guard -v
"""

import io
import runpy
import unittest
from contextlib import redirect_stdout
from unittest import mock

from scapy.all import ARP, Ether, IP, TCP, UDP

import arp_guard
from arp_guard import process_arp_packet, arp_cache

# Fake addresses used in the tests
GATEWAY_IP = "192.168.1.1"
GATEWAY_MAC = "00:1a:2b:3c:4d:5e"
PC_IP = "192.168.1.2"
PC_MAC = "00:1a:2b:3c:4d:5f"
ATTACKER_IP = "192.168.1.66"
ATTACKER_MAC = "de:ad:be:ef:00:01"


def is_at(ip, mac):
    """Build an ARP "is-at" reply (op=2): "ip is at mac"."""
    # dst is set explicitly so Scapy never tries to look up a MAC address
    # on the real network when the packet is converted to bytes.
    return Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=ip, hwsrc=mac)


def who_has(ip):
    """Build an ARP "who-has" request (op=1): "who has ip?"."""
    return Ether() / ARP(op=1, pdst=ip)


def run(packet):
    """Call process_arp_packet and return everything it printed."""
    output = io.StringIO()
    with redirect_stdout(output):
        process_arp_packet(packet)
    return output.getvalue()


class ArpGuardTestCase(unittest.TestCase):
    def setUp(self):
        # Start every test with an empty cache. We clear() it instead of
        # creating a new dict, because process_arp_packet uses this exact
        # object from the arp_guard module.
        arp_cache.clear()


class TestPacketFiltering(ArpGuardTestCase):
    """Step 2: only ARP "is-at" packets must be processed."""

    def test_non_arp_tcp_packet_is_ignored(self):
        out = run(Ether() / IP(dst="8.8.8.8") / TCP(dport=80))
        self.assertEqual(arp_cache, {})
        self.assertEqual(out, "")

    def test_non_arp_udp_packet_is_ignored(self):
        out = run(Ether() / IP(dst="8.8.8.8") / UDP(dport=53))
        self.assertEqual(arp_cache, {})
        self.assertEqual(out, "")

    def test_arp_who_has_request_is_ignored(self):
        out = run(who_has(GATEWAY_IP))
        self.assertEqual(arp_cache, {})
        self.assertEqual(out, "")

    def test_arp_is_at_reply_is_processed(self):
        run(is_at(GATEWAY_IP, GATEWAY_MAC))
        self.assertIn(GATEWAY_IP, arp_cache)

    def test_arp_without_ethernet_layer_is_processed(self):
        # A bare ARP layer (no Ether) must still be recognised.
        run(ARP(op=2, psrc=GATEWAY_IP, hwsrc=GATEWAY_MAC))
        self.assertEqual(arp_cache, {GATEWAY_IP: [GATEWAY_MAC]})

    def test_packet_parsed_from_raw_bytes(self):
        # Simulates a real capture: sniff() gives us packets decoded
        # from raw bytes, not packets we built ourselves.
        raw = bytes(is_at(GATEWAY_IP, GATEWAY_MAC))
        run(Ether(raw))
        self.assertEqual(arp_cache, {GATEWAY_IP: [GATEWAY_MAC]})


class TestCacheUpdate(ArpGuardTestCase):
    """Step 2: arp_cache must be filled with IP -> [MAC, ...]."""

    def test_new_ip_creates_entry_with_a_list(self):
        out = run(is_at(GATEWAY_IP, GATEWAY_MAC))
        self.assertEqual(arp_cache, {GATEWAY_IP: [GATEWAY_MAC]})
        self.assertIn("[NEW]", out)
        self.assertNotIn("[WARNING]", out)

    def test_keys_and_values_are_strings_in_a_list(self):
        run(is_at(GATEWAY_IP, GATEWAY_MAC))
        ip, macs = next(iter(arp_cache.items()))
        self.assertIsInstance(ip, str)
        self.assertIsInstance(macs, list)
        self.assertIsInstance(macs[0], str)

    def test_several_devices_no_warning(self):
        # Normal network: every device has its own IP and MAC.
        out = run(is_at(GATEWAY_IP, GATEWAY_MAC))
        out += run(is_at(PC_IP, PC_MAC))
        self.assertEqual(arp_cache, {GATEWAY_IP: [GATEWAY_MAC], PC_IP: [PC_MAC]})
        self.assertNotIn("[WARNING]", out)

    def test_same_ip_same_mac_twice_no_warning_no_duplicate(self):
        # Edge case: devices repeat ARP replies all the time.
        run(is_at(GATEWAY_IP, GATEWAY_MAC))
        out = run(is_at(GATEWAY_IP, GATEWAY_MAC))
        self.assertEqual(arp_cache, {GATEWAY_IP: [GATEWAY_MAC]})
        self.assertEqual(out, "")


class TestSpoofingDetection(ArpGuardTestCase):
    """Warnings for suspicious ARP replies."""

    def test_same_ip_new_mac_warns_and_appends(self):
        run(is_at(GATEWAY_IP, GATEWAY_MAC))
        out = run(is_at(GATEWAY_IP, ATTACKER_MAC))
        # The warning must contain the IP and the list of known MACs.
        self.assertIn("[WARNING]", out)
        self.assertIn(GATEWAY_IP, out)
        self.assertIn(str([GATEWAY_MAC]), out)
        # Both MACs are kept: we can't tell which one is the real one.
        self.assertEqual(arp_cache[GATEWAY_IP], [GATEWAY_MAC, ATTACKER_MAC])

    def test_three_macs_for_one_ip(self):
        run(is_at(GATEWAY_IP, GATEWAY_MAC))
        run(is_at(GATEWAY_IP, ATTACKER_MAC))
        out = run(is_at(GATEWAY_IP, "11:22:33:44:55:66"))
        self.assertIn("[WARNING]", out)
        self.assertEqual(len(arp_cache[GATEWAY_IP]), 3)

    def test_same_mac_for_different_ips_warns(self):
        # Edge case asked by the assignment: one MAC claiming two IPs.
        run(is_at(PC_IP, ATTACKER_MAC))
        out = run(is_at(GATEWAY_IP, ATTACKER_MAC))
        self.assertIn("[WARNING]", out)
        self.assertIn(ATTACKER_MAC, out)
        self.assertIn(PC_IP, out)
        # Both IPs are still recorded with that MAC.
        self.assertEqual(arp_cache, {PC_IP: [ATTACKER_MAC], GATEWAY_IP: [ATTACKER_MAC]})

    def test_man_in_the_middle_scenario(self):
        # The attack from class: the attacker joins with its own IP, then
        # tells everyone "the gateway's IP is at MY MAC".
        run(is_at(GATEWAY_IP, GATEWAY_MAC))    # real gateway
        run(is_at(ATTACKER_IP, ATTACKER_MAC))  # attacker's own IP
        out = run(is_at(GATEWAY_IP, ATTACKER_MAC))  # poisoning
        # Two warnings: gateway IP has a new MAC, and attacker's MAC has 2 IPs.
        self.assertEqual(out.count("[WARNING]"), 2)
        self.assertEqual(arp_cache[GATEWAY_IP], [GATEWAY_MAC, ATTACKER_MAC])

    def test_repeated_poisoning_warns_only_once(self):
        # An attacker keeps shouting the same lie: we warn the first time,
        # then don't flood the screen or the list.
        run(is_at(GATEWAY_IP, GATEWAY_MAC))
        first = run(is_at(GATEWAY_IP, ATTACKER_MAC))
        second = run(is_at(GATEWAY_IP, ATTACKER_MAC))
        self.assertIn("[WARNING]", first)
        self.assertEqual(second, "")
        self.assertEqual(arp_cache[GATEWAY_IP], [GATEWAY_MAC, ATTACKER_MAC])


class TestSniffSetup(unittest.TestCase):
    """Step 3: sniff() must be called with the right arguments."""

    def test_sniff_called_with_arp_filter_callback_and_no_store(self):
        # Replace Scapy's real sniff() with a fake one, then run the script
        # as if from the command line. No packets are captured, no sudo needed.
        with mock.patch("scapy.all.sniff") as fake_sniff, redirect_stdout(io.StringIO()):
            globals_after = runpy.run_path(arp_guard.__file__, run_name="__main__")
        fake_sniff.assert_called_once()
        kwargs = fake_sniff.call_args.kwargs
        self.assertEqual(kwargs["filter"], "arp")
        self.assertEqual(kwargs["store"], 0)
        self.assertIs(kwargs["prn"], globals_after["process_arp_packet"])

    def test_importing_does_not_start_sniffing(self):
        # Thanks to `if __name__ == "__main__"`, importing must not sniff.
        with mock.patch("scapy.all.sniff") as fake_sniff:
            runpy.run_path(arp_guard.__file__, run_name="arp_guard")
        fake_sniff.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
