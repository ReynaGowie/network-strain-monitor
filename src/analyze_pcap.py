import json
import sys
from collections import Counter
from pathlib import Path

import pandas as pd
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, rdpcap


def get_protocol(packet):
    if packet.haslayer(DNS):
        return "DNS"
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(ARP):
        return "ARP"
    return "Other"


def safe_decode(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="ignore")
    return str(value)


def is_syn_only(packet):
    if not packet.haslayer(TCP):
        return False
    flags = packet[TCP].flags
    return flags == "S" or int(flags) == 0x02


def packet_label(count):
    return "packet" if count == 1 else "packets"


def percent(part, whole):
    if whole == 0:
        return 0
    return round(part / whole * 100, 2)


def concentration(counter, total):
    if not counter or total == 0:
        return {
            "item": "",
            "count": 0,
            "percent": 0,
        }

    item, count = counter.most_common(1)[0]
    return {
        "item": item,
        "count": count,
        "percent": percent(count, total),
    }


def get_risk_level(score):
    if score >= 75:
        return "High"
    if score >= 40:
        return "Moderate"
    return "Low"


def repeated_items(counter, minimum_count=2):
    return [
        {"item": item, "count": count}
        for item, count in counter.most_common()
        if count >= minimum_count
    ]


def calculate_strain_signals(
    packets,
    duration,
    protocol_counts,
    source_ips,
    destination_ips,
    destination_ports,
    dns_queries,
    syn_counts,
):
    total_packets = len(packets)
    ip_packet_count = sum(source_ips.values())
    transport_packet_count = sum(destination_ports.values())
    dns_query_count = sum(dns_queries.values())
    packets_per_second = round(total_packets / duration, 2) if duration > 0 else 0

    source_concentration = concentration(source_ips, ip_packet_count)
    destination_concentration = concentration(destination_ips, ip_packet_count)
    port_concentration = concentration(destination_ports, transport_packet_count)
    dns_query_concentration = concentration(dns_queries, dns_query_count)
    protocol_concentration = concentration(protocol_counts, total_packets)

    repeated_dns_queries = repeated_items(dns_queries)
    repeated_syn_destinations = repeated_items(syn_counts, minimum_count=3)
    unusual_ports = [
        {"port": port, "count": count}
        for port, count in destination_ports.most_common()
        if port.split("/", 1)[1] not in {"22", "53", "80", "123", "443"}
        and count >= max(3, round(transport_packet_count * 0.2))
    ]

    score = 0
    primary_drivers = []
    recommended_next_steps = []

    if source_concentration["percent"] >= 50:
        score += 20
        primary_drivers.append("High source IP concentration")
        recommended_next_steps.append(
            "Review whether the highest-volume source host is expected to generate this share of traffic."
        )
    elif source_concentration["percent"] >= 35:
        score += 10
        primary_drivers.append("Moderate source IP concentration")

    if destination_concentration["percent"] >= 50:
        score += 15
        primary_drivers.append("Traffic clustered around a small number of destinations")
        recommended_next_steps.append(
            "Check whether the top destination represents a normal backend dependency or a possible bottleneck."
        )
    elif destination_concentration["percent"] >= 35:
        score += 8
        primary_drivers.append("Moderate destination concentration")

    total_syn_attempts = sum(syn_counts.values())
    if total_syn_attempts >= 10:
        score += 20
        primary_drivers.append("Elevated TCP SYN attempts")
        recommended_next_steps.append(
            "Compare TCP SYN volume against successful connections to identify retry or response issues."
        )
    elif total_syn_attempts >= 3:
        score += 15
        primary_drivers.append("Repeated TCP SYN attempts")
        recommended_next_steps.append(
            "Review connection retry behavior for destinations receiving repeated SYN packets."
        )

    if repeated_dns_queries:
        score += 10
        primary_drivers.append("Repeated DNS queries")
        recommended_next_steps.append(
            "Review repeated DNS lookups for resolver instability, short TTLs, or application retry loops."
        )

    if dns_query_concentration["percent"] >= 50 and dns_query_count >= 2:
        score += 10
        primary_drivers.append("DNS clustering")

    if unusual_ports:
        score += 10
        primary_drivers.append("Unusual port activity")
        recommended_next_steps.append(
            "Validate whether high-volume nonstandard destination ports are expected for this environment."
        )

    if protocol_concentration["percent"] >= 70:
        score += 10
        primary_drivers.append("Protocol imbalance")
        recommended_next_steps.append(
            "Compare the protocol mix against expected application behavior and normal baselines."
        )

    if packets_per_second >= 1000:
        score += 15
        primary_drivers.append("Very high packets per second")
        recommended_next_steps.append(
            "Review load balancer, backend, and network telemetry for correlated throughput or latency changes."
        )
    elif packets_per_second >= 100:
        score += 10
        primary_drivers.append("High packets per second")

    score = min(score, 100)

    if not primary_drivers:
        primary_drivers.append("No major strain signals detected")
    if not recommended_next_steps:
        recommended_next_steps.append(
            "Use this capture as a baseline and compare future captures for traffic concentration or retry changes."
        )

    return {
        "packets_per_second": packets_per_second,
        "unique_source_ips": len(source_ips),
        "unique_destination_ips": len(destination_ips),
        "source_concentration": source_concentration,
        "destination_concentration": destination_concentration,
        "dns_query_concentration": dns_query_concentration,
        "protocol_concentration": protocol_concentration,
        "port_concentration": port_concentration,
        "repeated_syn_destinations": repeated_syn_destinations,
        "repeated_dns_queries": repeated_dns_queries,
        "unusual_ports": unusual_ports,
        "system_strain_index": score,
        "risk_level": get_risk_level(score),
        "primary_drivers": primary_drivers,
        "recommended_next_steps": recommended_next_steps,
    }


def analyze_pcap(pcap_path):
    packets = rdpcap(str(pcap_path))

    protocol_counts = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    destination_ports = Counter()
    dns_queries = Counter()
    conversations = Counter()
    syn_counts = Counter()

    first_time = None
    last_time = None

    for packet in packets:
        packet_time = float(packet.time)

        if first_time is None:
            first_time = packet_time
        last_time = packet_time

        protocol = get_protocol(packet)
        protocol_counts[protocol] += 1

        if packet.haslayer(IP):
            src = packet[IP].src
            dst = packet[IP].dst

            source_ips[src] += 1
            destination_ips[dst] += 1
            conversations[(src, dst)] += 1

        if packet.haslayer(TCP):
            dport = packet[TCP].dport
            destination_ports[f"TCP/{dport}"] += 1

            if is_syn_only(packet) and packet.haslayer(IP):
                syn_counts[packet[IP].dst] += 1

        if packet.haslayer(UDP):
            dport = packet[UDP].dport
            destination_ports[f"UDP/{dport}"] += 1

        if packet.haslayer(DNSQR):
            query = safe_decode(packet[DNSQR].qname).rstrip(".")
            if query:
                dns_queries[query] += 1

    duration = 0 if first_time is None or last_time is None else last_time - first_time

    strain_signals = calculate_strain_signals(
        packets,
        duration,
        protocol_counts,
        source_ips,
        destination_ips,
        destination_ports,
        dns_queries,
        syn_counts,
    )

    return {
        "total_packets": len(packets),
        "duration_seconds": round(duration, 2),
        "packets_per_second": strain_signals["packets_per_second"],
        "unique_source_ips": strain_signals["unique_source_ips"],
        "unique_destination_ips": strain_signals["unique_destination_ips"],
        "protocol_counts": protocol_counts,
        "top_sources": source_ips.most_common(10),
        "top_destinations": destination_ips.most_common(10),
        "top_ports": destination_ports.most_common(10),
        "top_dns_queries": dns_queries.most_common(20),
        "top_conversations": conversations.most_common(10),
        "syn_counts": syn_counts.most_common(10),
        "strain_signals": strain_signals,
        "system_strain_index": strain_signals["system_strain_index"],
        "risk_level": strain_signals["risk_level"],
        "primary_drivers": strain_signals["primary_drivers"],
        "recommended_next_steps": strain_signals["recommended_next_steps"],
    }


def save_csv_outputs(results, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)

    summary_rows = [
        {"metric": "total_packets", "value": str(results["total_packets"])},
        {"metric": "duration_seconds", "value": str(results["duration_seconds"])},
        {"metric": "packets_per_second", "value": str(results["packets_per_second"])},
        {"metric": "unique_source_ips", "value": str(results["unique_source_ips"])},
        {"metric": "unique_destination_ips", "value": str(results["unique_destination_ips"])},
        {"metric": "system_strain_index", "value": str(results["system_strain_index"])},
        {"metric": "risk_level", "value": results["risk_level"]},
    ]
    summary_rows.extend(
        {"metric": f"protocol_{protocol.lower()}", "value": str(count)}
        for protocol, count in results["protocol_counts"].most_common()
    )
    pd.DataFrame(summary_rows).to_csv(output_dir / "summary.csv", index=False)

    pd.DataFrame(
        results["protocol_counts"].items(),
        columns=["protocol", "packet_count"],
    ).to_csv(output_dir / "protocol_summary.csv", index=False)

    pd.DataFrame(
        results["top_sources"],
        columns=["source_ip", "packet_count"],
    ).to_csv(output_dir / "top_source_ips.csv", index=False)

    pd.DataFrame(
        results["top_destinations"],
        columns=["destination_ip", "packet_count"],
    ).to_csv(output_dir / "top_destination_ips.csv", index=False)

    top_ip_rows = [
        {"direction": "source", "ip": ip, "packet_count": count}
        for ip, count in results["top_sources"]
    ]
    top_ip_rows.extend(
        {"direction": "destination", "ip": ip, "packet_count": count}
        for ip, count in results["top_destinations"]
    )
    pd.DataFrame(top_ip_rows).to_csv(output_dir / "top_ips.csv", index=False)

    pd.DataFrame(
        results["top_ports"],
        columns=["port", "packet_count"],
    ).to_csv(output_dir / "top_ports.csv", index=False)

    pd.DataFrame(
        results["top_dns_queries"],
        columns=["dns_query", "count"],
    ).to_csv(output_dir / "dns_queries.csv", index=False)

    conversation_rows = [
        {"source_ip": pair[0], "destination_ip": pair[1], "packet_count": count}
        for pair, count in results["top_conversations"]
    ]

    pd.DataFrame(conversation_rows).to_csv(
        output_dir / "top_conversations.csv",
        index=False,
    )


def save_strain_index(results, output_path):
    output_path.parent.mkdir(parents=True, exist_ok=True)
    signal_summary_keys = {
        "system_strain_index",
        "risk_level",
        "primary_drivers",
        "recommended_next_steps",
    }

    payload = {
        "system_strain_index": results["system_strain_index"],
        "risk_level": results["risk_level"],
        "primary_drivers": results["primary_drivers"],
        "recommended_next_steps": results["recommended_next_steps"],
        "signals": {
            key: value
            for key, value in results["strain_signals"].items()
            if key not in signal_summary_keys
        },
    }

    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def protocol_count(results, protocol):
    return results["protocol_counts"].get(protocol, 0)


def executive_summary(results):
    risk_level = results["risk_level"].lower()
    drivers = results["primary_drivers"]

    if drivers == ["No major strain signals detected"]:
        return (
            f"This packet capture shows {risk_level} system strain. Traffic patterns "
            "appear relatively distributed, with no major concentration, retry, or DNS "
            "clustering signals in this sample."
        )

    driver_text = ", ".join(driver[0].lower() + driver[1:] for driver in drivers[:3])
    return (
        f"This packet capture shows {risk_level} system strain. The strongest "
        f"observability signals are {driver_text}. These patterns are not automatically "
        "operational problems, but they indicate network behavior worth reviewing in a "
        "production environment."
    )


def format_signal(signal, unit="packets"):
    item = signal["item"] or "N/A"
    if signal["count"] == 1 and unit.endswith("s"):
        unit = unit[:-1]
    return f"{item}: {signal['count']} {unit} ({signal['percent']}%)"


def build_report(results, report_path, pcap_name):
    report_path.parent.mkdir(parents=True, exist_ok=True)
    signals = results["strain_signals"]

    lines = []
    lines.append("# Network Strain Report")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append(executive_summary(results))
    lines.append("")

    lines.append("## Capture Overview")
    lines.append(f"- Source file: {pcap_name}")
    lines.append(f"- Total packets: {results['total_packets']}")
    lines.append(f"- Capture duration: {results['duration_seconds']} seconds")
    lines.append(f"- Packets per second: {results['packets_per_second']}")
    lines.append(f"- Unique source IPs: {results['unique_source_ips']}")
    lines.append(f"- Unique destination IPs: {results['unique_destination_ips']}")
    lines.append("")

    lines.append("## System Strain Index")
    lines.append(f"- Score: {results['system_strain_index']}/100")
    lines.append(f"- Risk level: {results['risk_level']}")
    lines.append("- Primary drivers:")
    for driver in results["primary_drivers"]:
        lines.append(f"  - {driver}")
    lines.append("")

    lines.append("## Protocol Mix")
    for protocol in ["TCP", "UDP", "DNS", "ICMP", "ARP", "Other"]:
        lines.append(f"- {protocol}: {protocol_count(results, protocol)}")
    lines.append(f"- Protocol imbalance signal: {format_signal(signals['protocol_concentration'])}")
    lines.append("")

    lines.append("## Host Concentration")
    lines.append(f"- Source concentration: {format_signal(signals['source_concentration'])}")
    lines.append(f"- Destination concentration: {format_signal(signals['destination_concentration'])}")
    lines.append("")
    lines.append("Top source IPs:")
    for ip, count in results["top_sources"]:
        lines.append(f"- {ip}: {count} {packet_label(count)}")
    lines.append("")
    lines.append("Top destination IPs:")
    for ip, count in results["top_destinations"]:
        lines.append(f"- {ip}: {count} {packet_label(count)}")
    lines.append("")

    lines.append("## Connection Attempt Patterns")
    if results["syn_counts"]:
        lines.append("TCP SYN activity and repeated connection attempts:")
        for ip, count in results["syn_counts"]:
            lines.append(f"- {ip}: {count} SYN {packet_label(count)}")
    else:
        lines.append("- No repeated TCP SYN activity found.")
    lines.append("")

    lines.append("Top destination ports:")
    for port, count in results["top_ports"]:
        lines.append(f"- {port}: {count} {packet_label(count)}")
    lines.append("")

    if signals["unusual_ports"]:
        lines.append("Unusual port activity:")
        for port in signals["unusual_ports"]:
            lines.append(f"- {port['port']}: {port['count']} {packet_label(port['count'])}")
        lines.append("")

    lines.append("## DNS Activity")
    lines.append(f"- DNS query concentration: {format_signal(signals['dns_query_concentration'], 'queries')}")
    if results["top_dns_queries"]:
        lines.append("")
        lines.append("Top queried domains:")
        for query, count in results["top_dns_queries"]:
            lines.append(f"- {query}: {count}")
    else:
        lines.append("- No DNS queries found.")
    lines.append("")

    lines.append("## Operational Interpretation")
    lines.append(
        "This report treats packet traffic as network observability data. "
        "Traffic concentration, repeated connection attempts, DNS clustering, protocol "
        "imbalance, and unusual port activity can indicate packet-level strain signals "
        "that may deserve operational review. The goal is to support troubleshooting "
        "and closer inspection, not to label traffic as good or bad."
    )
    lines.append("")

    lines.append("## Recommended Next Steps")
    for step in results["recommended_next_steps"]:
        lines.append(f"- {step}")

    report_path.write_text("\n".join(lines), encoding="utf-8")


def main():
    if len(sys.argv) < 2:
        print("Usage: python src/analyze_pcap.py data/sample.pcap")
        sys.exit(1)

    pcap_path = Path(sys.argv[1])

    if not pcap_path.exists():
        print(f"File not found: {pcap_path}")
        sys.exit(1)

    results = analyze_pcap(pcap_path)

    output_dir = Path("outputs")
    report_path = Path("reports") / "network_strain_report.md"
    sample_report_path = Path("reports") / f"{pcap_path.stem}_report.md"
    generic_report_path = Path("reports") / "report.md"

    save_csv_outputs(results, output_dir)
    save_strain_index(results, output_dir / "strain_index.json")
    build_report(results, report_path, pcap_path.name)
    build_report(results, sample_report_path, pcap_path.name)
    build_report(results, generic_report_path, pcap_path.name)

    print("Analysis complete.")
    print(f"CSV files saved to: {output_dir}")
    print(f"Report saved to: {report_path}")
    print(f"Sample report saved to: {sample_report_path}")
    print(f"Generic report saved to: {generic_report_path}")


if __name__ == "__main__":
    main()
