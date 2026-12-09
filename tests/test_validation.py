"""Тесты сборки и разбора DNS-пакетов (проверка DNS без dig)."""
from __future__ import annotations

import socket
import struct
import unittest

from core.validation_engine import build_dns_query, encode_name, parse_dns_response


class DnsPacketTest(unittest.TestCase):
    def test_encode_name(self):
        self.assertEqual(encode_name("example.com"), b"\x07example\x03com\x00")
        self.assertEqual(encode_name("a.b."), b"\x01a\x01b\x00")

    def test_query_header(self):
        query = build_dns_query("example.com", qid=0x1234)
        qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", query[:12])
        self.assertEqual(qid, 0x1234)
        self.assertEqual(flags & 0x0100, 0x0100)  # recursion desired
        self.assertEqual((qd, an, ns, ar), (1, 0, 0, 0))

    def test_parse_compressed_answer(self):
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = encode_name("example.com") + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
        parsed = parse_dns_response(header + question + answer)
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(parsed["answers"][0]["value"], "93.184.216.34")
        self.assertEqual(parsed["answers"][0]["name"], "example.com")

    def test_parse_nxdomain(self):
        header = struct.pack("!HHHHHH", 1, 0x8183, 1, 0, 0, 0)
        question = encode_name("missing.example") + struct.pack("!HH", 1, 1)
        parsed = parse_dns_response(header + question)
        self.assertEqual(parsed["rcode"], 3)
        self.assertEqual(parsed["answers"], [])

    def test_short_packet_raises(self):
        with self.assertRaises(ValueError):
            parse_dns_response(b"\x00\x01")


if __name__ == "__main__":
    unittest.main()
