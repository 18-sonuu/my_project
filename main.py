
import argparse
from packet_analyzer.pcap import PcapReader
from packet_analyzer.parser import parse_packet, print_packet_summary
from packet_analyzer.dpi import DPIEngine, DPIConfig

def simple_mode(pcap_file, max_packets=-1):
    reader=PcapReader(pcap_file)
    reader.open()
    count=errors=0
    try:
        for raw in reader.packets():
            count += 1
            pkt=parse_packet(raw)
            if pkt is None:
                errors += 1
                continue
            print_packet_summary(pkt,count)
            if max_packets>0 and count>=max_packets:
                print(f"\n(Stopped after {max_packets} packets)")
                break
    finally:
        reader.close()
    print(f"\n====================================\nSummary:\n  Total packets read:  {count}\n  Parse errors:        {errors}\n====================================")

def dpi_mode(args):
    engine=DPIEngine(DPIConfig(args.lbs,args.fps,args.verbose,args.rules or ""))
    engine.initialize()
    for ip in args.block_ip: engine.block_ip(ip)
    for app in args.block_app: engine.block_app(app)
    for domain in args.block_domain: engine.block_domain(domain)
    for port in args.block_port: engine.block_port(port)
    engine.process_file(args.input,args.output)
    print(f"\nProcessing complete!\nOutput written to: {args.output}")
    engine.report()

def main():
    parser=argparse.ArgumentParser(description="Pure-Python Packet Analyzer / DPI Engine")
    sub=parser.add_subparsers(dest="command")

    p=sub.add_parser("analyze",help="Print packet summaries")
    p.add_argument("pcap_file")
    p.add_argument("max_packets",nargs="?",type=int,default=-1)

    p=sub.add_parser("dpi",help="Filter a PCAP using DPI rules")
    p.add_argument("input"); p.add_argument("output")
    p.add_argument("--block-ip",action="append",default=[])
    p.add_argument("--block-app",action="append",default=[])
    p.add_argument("--block-domain",action="append",default=[])
    p.add_argument("--block-port",action="append",type=int,default=[])
    p.add_argument("--rules")
    p.add_argument("--lbs",type=int,default=2); p.add_argument("--fps",type=int,default=2)
    p.add_argument("--verbose",action="store_true")
    args=parser.parse_args()
    if args.command=="analyze": simple_mode(args.pcap_file,args.max_packets)
    elif args.command=="dpi": dpi_mode(args)
    else: parser.print_help()

if __name__=="__main__": main()
