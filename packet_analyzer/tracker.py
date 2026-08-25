
import time
from .types import Connection, ConnectionState, PacketAction, FiveTuple, AppType

class ConnectionTracker:
    def __init__(self, max_connections=100000):
        self.connections={}
        self.max_connections=max_connections
        self.total_seen=0
        self.classified_count=0
        self.blocked_count=0

    def get_or_create(self, tuple_):
        c=self.connections.get(tuple_)
        if c is None: c=self.connections.get(tuple_.reverse())
        if c is not None: return c
        if len(self.connections)>=self.max_connections:
            oldest=min(self.connections, key=lambda k:self.connections[k].last_seen)
            del self.connections[oldest]
        c=Connection(tuple_)
        self.connections[tuple_]=c
        self.total_seen+=1
        return c

    def update(self,c,size,is_outbound=True):
        c.last_seen=time.monotonic()
        if is_outbound: c.packets_out+=1; c.bytes_out+=size
        else: c.packets_in+=1; c.bytes_in+=size

    def classify(self,c,app,sni=""):
        if c.state != ConnectionState.CLASSIFIED:
            c.app_type=app; c.sni=sni; c.state=ConnectionState.CLASSIFIED; self.classified_count+=1

    def block(self,c):
        if c.state != ConnectionState.BLOCKED:
            c.state=ConnectionState.BLOCKED; c.action=PacketAction.DROP; self.blocked_count+=1

    def update_tcp(self,c,flags):
        if flags & 0x02:
            if flags & 0x10: c.syn_ack_seen=True
            else: c.syn_seen=True
        if c.syn_seen and c.syn_ack_seen and flags & 0x10 and c.state==ConnectionState.NEW:
            c.state=ConnectionState.ESTABLISHED
        if flags & 0x01: c.fin_seen=True
        if flags & 0x04: c.state=ConnectionState.CLOSED
        if c.fin_seen and flags & 0x10: c.state=ConnectionState.CLOSED

    def cleanup(self, timeout=300):
        now=time.monotonic()
        for k,c in list(self.connections.items()):
            if now-c.last_seen>timeout or c.state==ConnectionState.CLOSED:
                del self.connections[k]

    def stats(self):
        return {"active_connections":len(self.connections),
                "total_connections_seen":self.total_seen,
                "classified_connections":self.classified_count,
                "blocked_connections":self.blocked_count}
