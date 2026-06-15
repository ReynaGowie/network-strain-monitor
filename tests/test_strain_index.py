import sys
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from analyze_pcap import calculate_strain_signals


def score_for(
    *,
    packets=None,
    duration=10,
    protocol_counts=None,
    source_ips=None,
    destination_ips=None,
    destination_ports=None,
    dns_queries=None,
    syn_counts=None,
):
    return calculate_strain_signals(
        packets=packets or [object()] * 10,
        duration=duration,
        protocol_counts=protocol_counts or Counter({"TCP": 5, "UDP": 5}),
        source_ips=source_ips
        or Counter({f"10.0.0.{index}": 1 for index in range(1, 11)}),
        destination_ips=destination_ips
        or Counter({f"10.0.1.{index}": 1 for index in range(1, 11)}),
        destination_ports=destination_ports
        or Counter({f"TCP/{8000 + index}": 1 for index in range(10)}),
        dns_queries=dns_queries or Counter(),
        syn_counts=syn_counts or Counter(),
    )


class StrainIndexTests(unittest.TestCase):
    def test_low_concentration_keeps_score_low(self):
        signals = score_for(
            destination_ports=Counter(
                {
                    "TCP/80": 3,
                    "TCP/443": 3,
                    "UDP/53": 2,
                    "UDP/123": 2,
                }
            )
        )

        self.assertEqual(signals["system_strain_index"], 0)
        self.assertEqual(signals["risk_level"], "Low")
        self.assertEqual(signals["primary_drivers"], ["No major strain signals detected"])

    def test_repeated_syn_attempts_increase_score(self):
        baseline = score_for(
            destination_ports=Counter({"TCP/80": 5, "TCP/443": 5}),
        )
        with_syns = score_for(
            destination_ports=Counter({"TCP/80": 5, "TCP/443": 5}),
            syn_counts=Counter({"10.0.1.10": 3}),
        )

        self.assertGreater(
            with_syns["system_strain_index"],
            baseline["system_strain_index"],
        )
        self.assertIn("Repeated TCP SYN attempts", with_syns["primary_drivers"])

    def test_repeated_dns_queries_increase_score(self):
        baseline = score_for()
        with_dns_repeats = score_for(dns_queries=Counter({"api.example.com": 2}))

        self.assertGreater(
            with_dns_repeats["system_strain_index"],
            baseline["system_strain_index"],
        )
        self.assertIn("Repeated DNS queries", with_dns_repeats["primary_drivers"])

    def test_unusual_ports_increase_score(self):
        baseline = score_for(
            destination_ports=Counter({"TCP/80": 5, "TCP/443": 5}),
        )
        with_unusual_ports = score_for(
            destination_ports=Counter({"TCP/9000": 3, "TCP/80": 4, "TCP/443": 3}),
        )

        self.assertGreater(
            with_unusual_ports["system_strain_index"],
            baseline["system_strain_index"],
        )
        self.assertIn("Unusual port activity", with_unusual_ports["primary_drivers"])


if __name__ == "__main__":
    unittest.main()
