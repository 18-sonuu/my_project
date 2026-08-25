
from dataclasses import dataclass, field
from enum import Enum
import time
from typing import Optional

class AppType(str, Enum):
    UNKNOWN="Unknown"; HTTP="HTTP"; HTTPS="HTTPS"; DNS="DNS"; TLS="TLS"; QUIC="QUIC"
    GOOGLE="Google"; FACEBOOK="Facebook"; YOUTUBE="YouTube"; TWITTER="Twitter/X"
    INSTAGRAM="Instagram"; NETFLIX="Netflix"; AMAZON="Amazon"; MICROSOFT="Microsoft"
    APPLE="Apple"; WHATSAPP="WhatsApp"; TELEGRAM="Telegram"; TIKTOK="TikTok"
    SPOTIFY="Spotify"; ZOOM="Zoom"; DISCORD="Discord"; GITHUB="GitHub"; CLOUDFLARE="Cloudflare"

class ConnectionState(str, Enum):
    NEW="NEW"; ESTABLISHED="ESTABLISHED"; CLASSIFIED="CLASSIFIED"; BLOCKED="BLOCKED"; CLOSED="CLOSED"

class PacketAction(str, Enum):
    FORWARD="FORWARD"; DROP="DROP"; INSPECT="INSPECT"; LOG_ONLY="LOG_ONLY"

@dataclass(frozen=True)
class FiveTuple:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    def reverse(self):
        return FiveTuple(self.dst_ip, self.src_ip, self.dst_port, self.src_port, self.protocol)
    def __str__(self):
        proto = {6:"TCP",17:"UDP"}.get(self.protocol, "?")
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} ({proto})"

@dataclass
class Connection:
    tuple: FiveTuple
    state: ConnectionState = ConnectionState.NEW
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    action: PacketAction = PacketAction.FORWARD
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False
