
import struct
from dataclasses import dataclass
from typing import Iterator, BinaryIO

@dataclass
class PcapGlobalHeader:
    magic_number: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    network: int
    endian: str

@dataclass
class RawPacket:
    ts_sec: int
    ts_usec: int
    incl_len: int
    orig_len: int
    data: bytes

class PcapReader:
    """Classic PCAP reader, matching the original C++ reader."""
    def __init__(self, filename: str):
        self.filename = filename
        self.file: BinaryIO | None = None
        self.header: PcapGlobalHeader | None = None

    def open(self) -> PcapGlobalHeader:
        self.file = open(self.filename, "rb")
        raw = self.file.read(24)
        if len(raw) != 24:
            self.close()
            raise ValueError("Could not read PCAP global header")

        magic = raw[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
            magic_number = 0xA1B2C3D4
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
            magic_number = 0xA1B2C3D4
        elif magic == b"\x4d\x3c\xb2\xa1":  # nanosecond little-endian
            endian = "<"
            magic_number = 0xA1B23C4D
        elif magic == b"\xa1\xb2\x3c\x4d":  # nanosecond big-endian
            endian = ">"
            magic_number = 0xA1B23C4D
        else:
            self.close()
            raise ValueError(f"Invalid PCAP magic number: {magic.hex()}")

        version_major, version_minor, thiszone, sigfigs, snaplen, network = struct.unpack(
            endian + "HHIIII", raw[4:]
        )
        self.header = PcapGlobalHeader(
            magic_number, version_major, version_minor, thiszone,
            sigfigs, snaplen, network, endian
        )
        return self.header

    def packets(self) -> Iterator[RawPacket]:
        if self.file is None or self.header is None:
            self.open()
        assert self.file is not None and self.header is not None
        endian = self.header.endian
        while True:
            hdr = self.file.read(16)
            if not hdr:
                break
            if len(hdr) != 16:
                raise ValueError("Truncated PCAP packet header")
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", hdr)
            if incl_len > self.header.snaplen or incl_len > 65535:
                raise ValueError(f"Invalid packet length: {incl_len}")
            data = self.file.read(incl_len)
            if len(data) != incl_len:
                raise ValueError("Truncated PCAP packet data")
            yield RawPacket(ts_sec, ts_usec, incl_len, orig_len, data)

    def close(self):
        if self.file:
            self.file.close()
        self.file = None
        self.header = None

class PcapWriter:
    def __init__(self, filename: str, header: PcapGlobalHeader):
        self.filename = filename
        self.header = header
        self.file = None

    def open(self):
        self.file = open(self.filename, "wb")
        # Preserve the input file's endian convention.
        self.file.write(struct.pack(
            self.header.endian + "IHHIIII",
            self.header.magic_number,
            self.header.version_major, self.header.version_minor,
            self.header.thiszone, self.header.sigfigs,
            self.header.snaplen, self.header.network
        ))

    def write_packet(self, packet: RawPacket):
        if self.file is None:
            self.open()
        assert self.file is not None
        self.file.write(struct.pack(
            self.header.endian + "IIII",
            packet.ts_sec, packet.ts_usec,
            len(packet.data), packet.orig_len
        ))
        self.file.write(packet.data)

    def close(self):
        if self.file:
            self.file.close()
        self.file = None
