# Network Strain Monitor

**A Python-based packet analysis tool for identifying traffic patterns associated with system strain.**

Network Strain Monitor converts raw packet capture data into network observability signals. It parses PCAP files, summarizes protocol activity, identifies high-volume hosts, extracts DNS behavior, detects repeated connection attempts, and generates a plain-English operational report for review.

The project is designed around a simple systems question: **when does network activity stop looking like normal usage and start looking like strain?** Instead of treating packet volume as meaningful on its own, the monitor evaluates traffic concentration, repeated TCP SYN attempts, DNS clustering, protocol mix, and unusual port activity as signs that a system may deserve closer inspection.

## What It Does

- Parses packet capture files using Scapy
- Counts TCP, UDP, DNS, ICMP, ARP, and other traffic
- Identifies top source and destination IPs
- Summarizes top TCP/UDP destination ports
- Extracts DNS queries
- Analyzes traffic concentration and repeated connection attempts
- Calculates a System Strain Index
- Exports structured CSV, JSON, and Markdown reports

## System Strain Index

The System Strain Index is a simple scoring model that converts packet-level traffic patterns into observability signals, flagging conditions such as traffic concentration, repeated connection attempts, DNS clustering, protocol imbalance, and unusual port activity.

The System Strain Index is a heuristic scoring model for educational and portfolio use. It is not a validated operational metric and should be interpreted as a review signal, not a definitive diagnosis.

Example output:

```text
System Strain Index: 74/100
Risk Level: Moderate
Primary Drivers:
- High source IP concentration
- Elevated TCP SYN attempts
- Repeated DNS queries
- Traffic clustered around a small number of destinations
```

## Observability Signals

Basic metrics:

- Total packets
- Capture duration
- Packets per second
- Protocol breakdown
- Top source IPs
- Top destination IPs
- Top ports
- DNS queries

Strain-oriented metrics:

- Source concentration
- Destination concentration
- Repeated TCP SYN attempts
- Repeated DNS queries
- DNS query concentration
- Unusual port volume
- Protocol imbalance
- High packets per second

Final output fields:

- `system_strain_index`
- `risk_level`
- `primary_drivers`
- `recommended_next_steps`

## How It Works

```text
PCAP file -> Python parser -> signal extraction -> System Strain Index -> CSV/JSON/Markdown report
```

## Why This Project Matters

Systems often show signs of strain before users experience a visible failure. Those signs can appear as concentrated traffic, repeated connection attempts, unstable DNS behavior, unusual protocol patterns, or a small number of hosts becoming bottlenecks.

This project treats packet traffic as an observability problem. The goal is not to label traffic as "good" or "bad," but to convert low-level network behavior into interpretable signals for operational review. The monitor helps answer a practical question: which traffic patterns deserve a closer look?

## Connection to Live Application Work

This project was inspired by maintaining live web applications such as Crunch, a Vercel and Supabase-backed restaurant discovery platform. As applications grow, it becomes increasingly important to understand whether traffic patterns, database calls, and network behavior remain observable and interpretable.

## Portfolio Context

- Reliability Premium studies how productivity systems can misread human work signals.
- Crunch shows live full-stack product and data work.
- Network Strain Monitor shows how technical systems can surface strain signals from low-level traffic data.

## Example Scenario

Scenario: A live web app is experiencing slow page loads. The packet capture shows that most traffic is concentrated between one client and one backend endpoint, DNS queries repeat frequently, and TCP SYN attempts are elevated. The monitor flags this as moderate system strain and recommends reviewing DNS resolution, backend response patterns, and connection retry behavior.

## Tech Stack

- Python
- Scapy
- pandas
- PCAP files
- Git/GitHub

## How to Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python src/analyze_pcap.py data/sample.pcap
```

## Sample Input

`data/sample.pcap` is a synthetic packet capture generated for demonstration and testing. It includes a small mix of DNS, TCP, UDP, ICMP, and ARP traffic, including repeated DNS queries and repeated TCP SYN attempts so the monitor can demonstrate moderate system strain signals.

The sample does not contain private network traffic. For real analysis, use public sample captures, sanitized lab captures, or packet captures collected with permission.

## Outputs

The tool creates CSV and JSON files in `outputs/` and Markdown reports in `reports/`.

Expected output files:

- `outputs/summary.csv`
- `outputs/protocol_summary.csv`
- `outputs/top_ips.csv`
- `outputs/top_source_ips.csv`
- `outputs/top_destination_ips.csv`
- `outputs/top_ports.csv`
- `outputs/dns_queries.csv`
- `outputs/top_conversations.csv`
- `outputs/strain_index.json`
- `reports/network_strain_report.md`
- `reports/report.md`

Example reports:

- `reports/baseline_report.md`
- `reports/dns_heavy_report.md`
- `reports/retry_pattern_report.md`

These example reports are synthetic scenarios that show how the monitor communicates different packet-level strain patterns.

## Validation

The project includes basic tests for the System Strain Index scoring logic:

- Low concentration traffic produces a low score
- Repeated TCP SYN attempts increase the score
- Repeated DNS queries increase the score
- Unusual destination ports increase the score

Run the tests with:

```bash
python -m unittest discover
```

## Resume Bullet

**Network Strain Monitor — Python Systems Project**

- Built a Python-based packet analysis tool that parses PCAP files and converts raw network traffic into observability signals, including protocol mix, host concentration, DNS activity, and repeated TCP connection attempts.
- Developed a System Strain Index to flag traffic patterns associated with concentrated load, repeated DNS lookups, retry behavior, protocol imbalance, and unusual port activity.
- Generated structured CSV, JSON, and Markdown reports to support network troubleshooting, operational review, and technical communication.

## Notes

This project supports network traffic analysis, troubleshooting, and educational use. It should only be used with packet captures that are public, synthetic, or collected with permission.

Do not commit private or sensitive packet captures. Use public sample files, sanitized lab captures, or synthetic captures like `data/sample.pcap`.

## License

This project is licensed under the GNU General Public License v2.0 or later.

This project uses Scapy, which is distributed under the GPLv2 license, and pandas, which is distributed under the BSD 3-Clause license.
