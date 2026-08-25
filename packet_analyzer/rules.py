
from dataclasses import dataclass
from .types import AppType

@dataclass(frozen=True)
class BlockReason:
    type: str
    detail: str

class RuleManager:
    def __init__(self):
        self.blocked_ips=set()
        self.blocked_apps=set()
        self.blocked_domains=set()
        self.domain_patterns=[]
        self.blocked_ports=set()

    def block_ip(self, ip): self.blocked_ips.add(ip)
    def unblock_ip(self, ip): self.blocked_ips.discard(ip)
    def block_app(self, app): self.blocked_apps.add(AppType(app) if not isinstance(app, AppType) else app)
    def unblock_app(self, app): self.blocked_apps.discard(AppType(app) if not isinstance(app, AppType) else app)
    def block_domain(self, domain):
        (self.domain_patterns if "*" in domain else self.blocked_domains).append(domain) if "*" in domain else self.blocked_domains.add(domain)
    def unblock_domain(self, domain):
        if "*" in domain:
            if domain in self.domain_patterns: self.domain_patterns.remove(domain)
        else: self.blocked_domains.discard(domain)
    def block_port(self, port): self.blocked_ports.add(int(port))
    def unblock_port(self, port): self.blocked_ports.discard(int(port))

    @staticmethod
    def domain_matches(domain, pattern):
        d, p = domain.lower(), pattern.lower()
        if p.startswith("*."):
            suffix=p[1:]
            return d.endswith(suffix) or d == p[2:]
        return False

    def is_domain_blocked(self, domain):
        return domain in self.blocked_domains or any(self.domain_matches(domain,p) for p in self.domain_patterns)

    def should_block(self, src_ip, dst_port, app, domain):
        if src_ip in self.blocked_ips: return BlockReason("IP", src_ip)
        if dst_port in self.blocked_ports: return BlockReason("PORT", str(dst_port))
        if app in self.blocked_apps: return BlockReason("APP", app.value)
        if domain and self.is_domain_blocked(domain): return BlockReason("DOMAIN", domain)
        return None

    def save_rules(self, filename):
        with open(filename,"w",encoding="utf-8") as f:
            f.write("[BLOCKED_IPS]\n")
            f.write("\n".join(sorted(self.blocked_ips))+"\n\n[BLOCKED_APPS]\n")
            f.write("\n".join(sorted(a.value for a in self.blocked_apps))+"\n\n[BLOCKED_DOMAINS]\n")
            f.write("\n".join(sorted(self.blocked_domains | set(self.domain_patterns)))+"\n\n[BLOCKED_PORTS]\n")
            f.write("\n".join(str(p) for p in sorted(self.blocked_ports))+"\n")

    def load_rules(self, filename):
        section=None
        with open(filename,encoding="utf-8") as f:
            for line in f:
                line=line.strip()
                if not line or line.startswith("#"): continue
                if line.startswith("[") and line.endswith("]"):
                    section=line[1:-1].upper(); continue
                try:
                    if section=="BLOCKED_IPS": self.block_ip(line)
                    elif section=="BLOCKED_APPS": self.block_app(line)
                    elif section=="BLOCKED_DOMAINS": self.block_domain(line)
                    elif section=="BLOCKED_PORTS": self.block_port(int(line))
                except ValueError:
                    pass
