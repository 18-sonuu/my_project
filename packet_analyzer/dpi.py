
from dataclasses import dataclass
from .types import FiveTuple, AppType, PacketAction, ConnectionState
from .parser import parse_packet, PROTO_TCP, PROTO_UDP
from .extractors import SNIExtractor, HTTPHostExtractor, DNSExtractor, QUICSNIExtractor
from .classification import sni_to_app_type
from .rules import RuleManager
from .tracker import ConnectionTracker
from .pcap import PcapReader, PcapWriter, RawPacket

@dataclass
class DPIConfig:
    num_load_balancers: int = 2
    fps_per_lb: int = 2
    verbose: bool = False
    rules_file: str = ""

class DPIEngine:
    def __init__(self, config=None):
        self.config=config or DPIConfig()
        self.rules=RuleManager()
        self.tracker=ConnectionTracker()
        self.stats={"total_packets":0,"total_bytes":0,"tcp_packets":0,"udp_packets":0,
                    "other_packets":0,"forwarded_packets":0,"dropped_packets":0,
                    "sni_extractions":0,"classification_hits":0}

    def initialize(self):
        if self.config.rules_file:
            self.rules.load_rules(self.config.rules_file)
        return True

    def block_ip(self, ip): self.rules.block_ip(ip)
    def unblock_ip(self, ip): self.rules.unblock_ip(ip)
    def block_app(self, app): self.rules.block_app(app)
    def unblock_app(self, app): self.rules.unblock_app(app)
    def block_domain(self, domain): self.rules.block_domain(domain)
    def unblock_domain(self, domain): self.rules.unblock_domain(domain)
    def block_port(self, port): self.rules.block_port(port)
    def unblock_port(self, port): self.rules.unblock_port(port)
    def load_rules(self, filename): self.rules.load_rules(filename)
    def save_rules(self, filename): self.rules.save_rules(filename)

    def _inspect(self, parsed, conn):
        payload=parsed.payload_data
        if not payload: return
        sni=SNIExtractor.extract(payload)
        if sni:
            self.stats["sni_extractions"]+=1
            app=sni_to_app_type(sni)
            self.tracker.classify(conn,app,sni)
            if app not in (AppType.UNKNOWN,AppType.HTTPS): self.stats["classification_hits"]+=1
            return
        host=HTTPHostExtractor.extract(payload) if parsed.dest_port==80 else None
        if host:
            app=sni_to_app_type(host)
            self.tracker.classify(conn,app,host)
            if app not in (AppType.UNKNOWN,AppType.HTTP): self.stats["classification_hits"]+=1
            return
        if parsed.dest_port==53 or parsed.src_port==53:
            domain=DNSExtractor.extract_query(payload)
            if domain:
                self.tracker.classify(conn,AppType.DNS,domain); return
        if parsed.dest_port==80:
            self.tracker.classify(conn,AppType.HTTP,"")
        elif parsed.dest_port==443:
            self.tracker.classify(conn,AppType.HTTPS,"")
        elif parsed.has_udp and parsed.dest_port==443:
            self.tracker.classify(conn,AppType.QUIC,"")

    def process_packet(self, raw):
        parsed=parse_packet(raw)
        if parsed is None or not parsed.has_ip or not (parsed.has_tcp or parsed.has_udp):
            return None, None
        tuple_=FiveTuple(parsed.src_ip,parsed.dest_ip,parsed.src_port,parsed.dest_port,parsed.protocol)
        conn=self.tracker.get_or_create(tuple_)
        self.tracker.update(conn,len(raw.data),True)
        if parsed.has_tcp: self.tracker.update_tcp(conn,parsed.tcp_flags)
        if conn.state==ConnectionState.BLOCKED:
            action=PacketAction.DROP
        else:
            if conn.state!=ConnectionState.CLASSIFIED and parsed.payload_length:
                self._inspect(parsed,conn)
            reason=self.rules.should_block(tuple_.src_ip,tuple_.dst_port,conn.app_type,conn.sni)
            if reason:
                self.tracker.block(conn); action=PacketAction.DROP
                if self.config.verbose:
                    print(f"[BLOCK] {reason.type}: {reason.detail}")
            else:
                action=PacketAction.FORWARD
        return parsed, action

    def process_file(self,input_file,output_file):
        reader=PcapReader(input_file)
        header=reader.open()
        writer=PcapWriter(output_file,header)
        writer.open()
        packet_id=0
        try:
            for raw in reader.packets():
                parsed,action=self.process_packet(raw)
                if parsed is None: continue
                packet_id+=1
                self.stats["total_packets"]+=1
                self.stats["total_bytes"]+=len(raw.data)
                if parsed.has_tcp: self.stats["tcp_packets"]+=1
                elif parsed.has_udp: self.stats["udp_packets"]+=1
                else: self.stats["other_packets"]+=1
                if action==PacketAction.DROP: self.stats["dropped_packets"]+=1
                else:
                    self.stats["forwarded_packets"]+=1
                    writer.write_packet(raw)
        finally:
            reader.close(); writer.close()
        return True

    def report(self):
        total=self.stats["total_packets"]
        drop_rate=(100*self.stats["dropped_packets"]/total) if total else 0
        print("\n================ DPI ENGINE STATISTICS ================")
        for k,v in self.stats.items(): print(f"{k:22}: {v}")
        print(f"{'drop_rate':22}: {drop_rate:.2f}%")
        print("\n================ CONNECTION STATISTICS ================")
        for k,v in self.tracker.stats().items(): print(f"{k:22}: {v}")
        apps={}
        domains={}
        for c in self.tracker.connections.values():
            apps[c.app_type.value]=apps.get(c.app_type.value,0)+1
            if c.sni: domains[c.sni]=domains.get(c.sni,0)+1
        print("\nApplication distribution:")
        for app,count in sorted(apps.items(),key=lambda x:x[1],reverse=True):
            print(f"  {app:15} {count}")
        if domains:
            print("\nTop domains:")
            for d,count in sorted(domains.items(),key=lambda x:x[1],reverse=True)[:20]:
                print(f"  {d:40} {count}")
