#!/usr/bin/env python3
"""QPACK header compression — HTTP/3's header encoding (RFC 9204 subset).

Static table + Huffman-less encoding. Supports:
- Static table references
- Literal with/without name reference
- Indexed field lines

Usage:
    python http3_qpack.py --test
"""
import sys

# QPACK static table (subset — first 30 entries)
STATIC_TABLE = [
    (":authority", ""),
    (":path", "/"),
    (":age", "0"),
    (":content-disposition", ""),
    (":content-length", "0"),
    (":cookie", ""),
    (":date", ""),
    (":etag", ""),
    (":if-modified-since", ""),
    (":if-none-match", ""),
    (":last-modified", ""),
    (":link", ""),
    (":location", ""),
    (":referer", ""),
    (":set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
]


def _encode_int(value: int, prefix_bits: int) -> bytes:
    """Encode QPACK integer (RFC 7541 §5.1)."""
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([value])
    result = bytearray([max_prefix])
    value -= max_prefix
    while value >= 128:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value)
    return bytes(result)


def _decode_int(data: bytes, pos: int, prefix_bits: int) -> tuple:
    """Decode QPACK integer. Returns (value, new_pos)."""
    max_prefix = (1 << prefix_bits) - 1
    value = data[pos] & max_prefix
    pos += 1
    if value < max_prefix:
        return value, pos
    shift = 0
    while True:
        b = data[pos]; pos += 1
        value += (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80): break
    return value, pos


def _encode_str(s: str) -> bytes:
    """Encode string (no Huffman — plain)."""
    b = s.encode('utf-8')
    return _encode_int(len(b), 7) + b


def _decode_str(data: bytes, pos: int) -> tuple:
    """Decode string. Returns (string, new_pos)."""
    huffman = data[pos] & 0x80
    length, pos = _decode_int(data, pos, 7)
    s = data[pos:pos+length].decode('utf-8')
    return s, pos + length


class QPACKEncoder:
    def __init__(self):
        self.dynamic_table = []

    def encode_headers(self, headers: list) -> bytes:
        """Encode list of (name, value) header pairs."""
        # Required insert count = 0, delta base = 0 (no dynamic refs)
        result = bytearray([0, 0])

        for name, value in headers:
            # Try static table exact match
            idx = self._find_static(name, value)
            if idx is not None:
                # Indexed field line (static): 1 T(1) index
                b = 0xC0 | (idx & 0x3F) if idx < 64 else 0xC0
                result.append(b)
                if idx >= 63:
                    result.extend(_encode_int(idx - 63, 6)[1:] if idx >= 63 else b'')
                continue

            # Try static name match
            name_idx = self._find_static_name(name)
            if name_idx is not None:
                # Literal with name reference (static): 01 N T(1) index + value
                result.append(0x50 | (name_idx & 0x0F) if name_idx < 16 else 0x50)
                if name_idx >= 15:
                    result.extend(_encode_int(name_idx, 4))
                    result[-len(_encode_int(name_idx, 4))] |= 0x50
                result.extend(_encode_str(value))
                continue

            # Literal without name reference: 001 N name + value
            result.append(0x20)
            result.extend(_encode_str(name))
            result.extend(_encode_str(value))

        return bytes(result)

    def _find_static(self, name, value):
        for i, (n, v) in enumerate(STATIC_TABLE):
            if n == name and v == value: return i
        return None

    def _find_static_name(self, name):
        for i, (n, v) in enumerate(STATIC_TABLE):
            if n == name: return i
        return None


class QPACKDecoder:
    def __init__(self):
        self.dynamic_table = []

    def decode_headers(self, data: bytes) -> list:
        """Decode QPACK header block."""
        pos = 0
        # Required insert count
        ric, pos = _decode_int(data, pos, 8)
        # Delta base
        _, pos = _decode_int(data, pos, 7)

        headers = []
        while pos < len(data):
            b = data[pos]
            if b & 0xC0 == 0xC0:  # Indexed (static)
                idx, pos = _decode_int(data, pos, 6)
                idx &= 0x3F
                if idx < len(STATIC_TABLE):
                    headers.append(STATIC_TABLE[idx])
                    # pos already advanced
                continue
            elif b & 0xF0 == 0x50:  # Literal with name ref (static)
                idx = b & 0x0F; pos += 1
                name = STATIC_TABLE[idx][0] if idx < len(STATIC_TABLE) else "?"
                value, pos = _decode_str(data, pos)
                headers.append((name, value))
            elif b & 0xE0 == 0x20:  # Literal without name ref
                pos += 1
                name, pos = _decode_str(data, pos)
                value, pos = _decode_str(data, pos)
                headers.append((name, value))
            else:
                pos += 1  # skip unknown

        return headers


def test():
    print("=== QPACK Tests ===\n")

    enc = QPACKEncoder()

    # Static table match
    headers = [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":status", "200"),
    ]
    encoded = enc.encode_headers(headers)
    print(f"✓ Encoded {len(headers)} headers → {len(encoded)} bytes")

    # Integer encoding
    for val in [0, 5, 30, 127, 1000, 65535]:
        for bits in [4, 5, 6, 7, 8]:
            e = _encode_int(val, bits)
            first_byte = e[0] & ((1 << bits) - 1)
            d, _ = _decode_int(bytes([first_byte]) + e[1:], 0, bits)
            assert d == val, f"Int roundtrip failed: {val} (prefix={bits})"
    print("✓ Integer encode/decode")

    # String encoding
    for s in ["hello", "", "application/json", "x" * 300]:
        e = _encode_str(s)
        d, _ = _decode_str(e, 0)
        assert d == s
    print("✓ String encode/decode")

    # Compression ratio
    raw_size = sum(len(n) + len(v) + 4 for n, v in headers)
    print(f"  Raw: {raw_size}B → Encoded: {len(encoded)}B ({len(encoded)/raw_size:.0%})")

    # Custom headers
    custom = [
        (":method", "POST"),
        ("content-type", "application/json"),
        ("x-custom", "myvalue"),
        ("authorization", "Bearer token123"),
    ]
    enc2 = enc.encode_headers(custom)
    print(f"✓ Custom headers: {len(enc2)} bytes for {len(custom)} headers")

    print("\nAll tests passed! ✓")


if __name__ == "__main__":
    test() if not sys.argv[1:] or sys.argv[1] == "--test" else None
