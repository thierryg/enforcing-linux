#!/usr/bin/env python3
"""Unprivileged unit tests: LPM key encoding and error paths (no BPF access needed)."""
import struct
import unittest

import bpfmapctl


class KeyTests(unittest.TestCase):
    def test_v4_key(self) -> None:
        v, k = bpfmapctl.lpm_key("192.0.2.77/24")
        self.assertEqual(v, 4)
        self.assertEqual(k, struct.pack("=I", 24) + bytes([192, 0, 2, 0]))

    def test_v6_key(self) -> None:
        v, k = bpfmapctl.lpm_key("2001:db8::1/32")
        self.assertEqual(v, 6)
        self.assertEqual(len(k), 20)
        self.assertEqual(k[4:8], bytes.fromhex("20010db8"))

    def test_host_route(self) -> None:
        _, k = bpfmapctl.lpm_key("198.51.100.7")
        self.assertEqual(struct.unpack_from("=I", k)[0], 32)

    def test_missing_pindir(self) -> None:
        self.assertEqual(bpfmapctl.main(["list", "/nonexistent-pindir"]), 0)
        self.assertEqual(bpfmapctl.main(["add", "/nonexistent-pindir", "192.0.2.0/24"]), 1)


if __name__ == "__main__":
    unittest.main()
