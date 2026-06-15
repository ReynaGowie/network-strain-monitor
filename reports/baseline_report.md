# Network Strain Report

## Executive Summary
This example packet capture shows low system strain. Traffic is distributed across multiple hosts, DNS activity is limited, and there are no repeated TCP SYN patterns that stand out as possible retry behavior. These patterns suggest a useful baseline for comparison with busier or less balanced captures.

## Capture Overview
- Source file: synthetic baseline scenario
- Total packets: 120
- Capture duration: 60.0 seconds
- Packets per second: 2.0
- Unique source IPs: 12
- Unique destination IPs: 18

## System Strain Index
- Score: 12/100
- Risk level: Low
- Primary drivers:
  - No major strain signals detected

## Protocol Mix
- TCP: 54
- UDP: 36
- DNS: 18
- ICMP: 8
- ARP: 4
- Other: 0
- Protocol imbalance signal: TCP: 54 packets (45.0%)

## Host Concentration
- Source concentration: 10.0.0.12: 14 packets (11.67%)
- Destination concentration: 10.0.1.20: 16 packets (13.33%)

Top source IPs:
- 10.0.0.12: 14 packets
- 10.0.0.8: 13 packets
- 10.0.0.4: 12 packets
- 10.0.0.2: 11 packets

Top destination IPs:
- 10.0.1.20: 16 packets
- 10.0.1.12: 13 packets
- 10.0.1.8: 11 packets
- 8.8.8.8: 10 packets

## Connection Attempt Patterns
- No repeated TCP SYN activity found.

Top destination ports:
- TCP/443: 28 packets
- TCP/80: 18 packets
- UDP/53: 18 packets
- UDP/123: 10 packets

## DNS Activity
- DNS query concentration: api.example.com: 3 queries (16.67%)

Top queried domains:
- api.example.com: 3
- assets.example.com: 2
- login.example.com: 2
- status.example.com: 1

## Operational Interpretation
This baseline report shows traffic that is relatively distributed across hosts, ports, and DNS queries. It provides a low-strain reference point that can help compare future captures during troubleshooting.

## Recommended Next Steps
- Use this capture as a baseline for comparing future traffic concentration, DNS clustering, or retry behavior.
- Track whether top source and destination hosts become more concentrated during slower application periods.
- Compare packet-level observations with application logs and infrastructure metrics.
