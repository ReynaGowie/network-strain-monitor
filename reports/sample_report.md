# Network Strain Report

## Executive Summary
This packet capture shows moderate system strain. The strongest observability signals are high source IP concentration, moderate destination concentration, repeated TCP SYN attempts. These patterns are not automatically operational problems, but they indicate network behavior worth reviewing in a production environment.

## Capture Overview
- Source file: sample.pcap
- Total packets: 9
- Capture duration: 8.0 seconds
- Packets per second: 1.12
- Unique source IPs: 4
- Unique destination IPs: 5

## System Strain Index
- Score: 63/100
- Risk level: Moderate
- Primary drivers:
  - High source IP concentration
  - Moderate destination concentration
  - Repeated TCP SYN attempts
  - Repeated DNS queries
  - DNS clustering

## Protocol Mix
- TCP: 3
- UDP: 1
- DNS: 3
- ICMP: 1
- ARP: 1
- Other: 0
- Protocol imbalance signal: DNS: 3 packets (33.33%)

## Host Concentration
- Source concentration: 10.0.0.5: 5 packets (62.5%)
- Destination concentration: 93.184.216.34: 3 packets (37.5%)

Top source IPs:
- 10.0.0.5: 5 packets
- 8.8.8.8: 1 packet
- 10.0.0.6: 1 packet
- 10.0.0.8: 1 packet

Top destination IPs:
- 93.184.216.34: 3 packets
- 10.0.0.5: 2 packets
- 8.8.8.8: 1 packet
- 10.0.0.1: 1 packet
- 1.1.1.1: 1 packet

## Connection Attempt Patterns
TCP SYN activity and repeated connection attempts:
- 93.184.216.34: 3 SYN packets

Top destination ports:
- UDP/53: 2 packets
- TCP/443: 2 packets
- UDP/53000: 1 packet
- TCP/80: 1 packet
- UDP/123: 1 packet

## DNS Activity
- DNS query concentration: example.com: 2 queries (66.67%)

Top queried domains:
- example.com: 2
- openai.com: 1

## Operational Interpretation
This report treats packet traffic as network observability data. Traffic concentration, repeated connection attempts, DNS clustering, protocol imbalance, and unusual port activity can indicate packet-level strain signals that may deserve operational review. The goal is to support troubleshooting and closer inspection, not to label traffic as good or bad.

## Recommended Next Steps
- Review whether the highest-volume source host is expected to generate this share of traffic.
- Review connection retry behavior for destinations receiving repeated SYN packets.
- Review repeated DNS lookups for resolver instability, short TTLs, or application retry loops.