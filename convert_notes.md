# C++ -> Python conversion notes

## Component mapping

| Original C++ | Python |
|---|---|
| `src/pcap_reader.cpp` | `packet_analyzer/pcap.py` |
| `src/packet_parser.cpp` | `packet_analyzer/parser.py` |
| `src/sni_extractor.cpp` | `packet_analyzer/extractors.py` |
| `src/types.cpp` + `include/types.h` | `packet_analyzer/types.py`, `classification.py` |
| `src/rule_manager.cpp` | `packet_analyzer/rules.py` |
| `src/connection_tracker.cpp` | `packet_analyzer/tracker.py` |
| `src/fast_path.cpp` + `src/dpi_engine.cpp` | `packet_analyzer/dpi.py` |
| `src/main.cpp` / `src/main_dpi.cpp` | `main.py` |

## Functional parity covered

- Classic PCAP reading/writing
- Ethernet and IPv4 parsing
- TCP/UDP parsing
- TCP flags and sequence/ACK fields
- TLS ClientHello SNI extraction
- HTTP Host extraction
- DNS query extraction
- Application classification
- Five-tuple connection tracking
- IP, port, application and domain rules
- Wildcard domain matching (`*.example.com`)
- Rule save/load
- Filtered PCAP output
- CLI analysis and DPI filtering

## Intentional difference

The original project uses a multi-threaded load-balancer/fast-path architecture. The Python version keeps the same analysis/filtering responsibilities in a simpler single-process pipeline first. This preserves behavior while making the Python implementation easier to test and maintain. Parallel processing can be added later as an optimization.
