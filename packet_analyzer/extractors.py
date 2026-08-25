
import struct
from typing import Optional

class SNIExtractor:
    @staticmethod
    def is_tls_client_hello(payload: bytes) -> bool:
        if len(payload) < 9 or payload[0] != 0x16:
            return False
        version = int.from_bytes(payload[1:3], "big")
        if not 0x0300 <= version <= 0x0304:
            return False
        record_len = int.from_bytes(payload[3:5], "big")
        if record_len > len(payload) - 5:
            return False
        return payload[5] == 0x01

    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        if not cls.is_tls_client_hello(payload):
            return None
        try:
            offset = 5
            handshake_len = int.from_bytes(payload[offset+1:offset+4], "big")
            offset += 4
            if offset + 2 + 32 > len(payload):
                return None
            offset += 2 + 32
            if offset >= len(payload): return None
            sid_len = payload[offset]
            offset += 1 + sid_len
            if offset + 2 > len(payload): return None
            suites_len = int.from_bytes(payload[offset:offset+2], "big")
            offset += 2 + suites_len
            if offset >= len(payload): return None
            comp_len = payload[offset]
            offset += 1 + comp_len
            if offset + 2 > len(payload): return None
            ext_len = int.from_bytes(payload[offset:offset+2], "big")
            offset += 2
            end = min(offset + ext_len, len(payload))
            while offset + 4 <= end:
                ext_type = int.from_bytes(payload[offset:offset+2], "big")
                ext_size = int.from_bytes(payload[offset+2:offset+4], "big")
                offset += 4
                if offset + ext_size > end: break
                if ext_type == 0x0000 and ext_size >= 5:
                    sni_list_len = int.from_bytes(payload[offset:offset+2], "big")
                    if sni_list_len < 3: break
                    sni_type = payload[offset+2]
                    sni_len = int.from_bytes(payload[offset+3:offset+5], "big")
                    if sni_type == 0 and sni_len <= ext_size - 5:
                        return payload[offset+5:offset+5+sni_len].decode("utf-8", "ignore")
                offset += ext_size
        except (IndexError, ValueError):
            return None
        return None

class HTTPHostExtractor:
    METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")
    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        if len(payload) < 4 or not any(payload.startswith(m) for m in cls.METHODS):
            return None
        for line in payload.splitlines():
            if line.lower().startswith(b"host:"):
                host = line[5:].strip().decode("utf-8", "ignore")
                return host.split(":", 1)[0]
        return None

class DNSExtractor:
    @staticmethod
    def extract_query(payload: bytes) -> Optional[str]:
        if len(payload) < 12:
            return None
        if payload[2] & 0x80:
            return None
        if int.from_bytes(payload[4:6], "big") == 0:
            return None
        offset, labels = 12, []
        while offset < len(payload):
            n = payload[offset]
            if n == 0: break
            if n > 63: break
            offset += 1
            if offset + n > len(payload): break
            labels.append(payload[offset:offset+n].decode("utf-8", "ignore"))
            offset += n
        return ".".join(labels) or None

class QUICSNIExtractor:
    @staticmethod
    def is_quic_initial(payload: bytes) -> bool:
        return len(payload) >= 5 and bool(payload[0] & 0x80)
    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        if not cls.is_quic_initial(payload):
            return None
        # Preserve the original project's intentionally simplified search.
        for i in range(5, len(payload) - 50):
            if payload[i] == 0x01:
                candidate = SNIExtractor.extract(payload[max(0, i-5):])
                if candidate:
                    return candidate
        return None
