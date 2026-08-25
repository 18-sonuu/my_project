import os
import tempfile
import unittest

from packet_analyzer.dpi import DPIConfig, DPIEngine
from packet_analyzer.pcap import PcapReader

ROOT = os.path.dirname(os.path.dirname(__file__))
SAMPLE = os.path.join(ROOT, "test_dpi.pcap")


class DpiEngineTests(unittest.TestCase):
    def test_sample_pcap_is_readable(self):
        reader = PcapReader(SAMPLE)
        reader.open()
        packets = list(reader.packets())
        reader.close()
        self.assertEqual(len(packets), 77)

    def test_youtube_domain_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "blocked.pcap")
            engine = DPIEngine(DPIConfig(verbose=False))
            engine.initialize()
            engine.block_domain("*.youtube.com")
            engine.process_file(SAMPLE, output)

            self.assertEqual(engine.stats["total_packets"], 77)
            self.assertEqual(engine.stats["dropped_packets"], 2)
            self.assertEqual(engine.stats["forwarded_packets"], 75)
            self.assertEqual(engine.tracker.stats()["blocked_connections"], 2)
            self.assertTrue(os.path.exists(output))


if __name__ == "__main__":
    unittest.main()
