# Network Strain Report

## Executive Summary
This example packet capture shows moderate system strain driven primarily by DNS clustering. A large share of DNS activity repeats against a small number of domains, which may indicate short cache lifetimes, resolver instability, or application retry behavior. These patterns are not a diagnosis, but they may deserve operational review if they appear during slow page loads or intermittent service behavior.

## Capture Overview
- Source file: synthetic DNS-heavy scenario
- Total packets: 240
- Capture duration: 75.0 seconds
- Packets per second: 3.2
- Unique source IPs: 9
- Unique destination IPs: 11

## System Strain Index
- Score: 48/100
- Risk level: Moderate
- Primary drivers:
  - Repeated DNS queries
  - DNS clustering
  - Moderate destination concentration

## Protocol Mix
- TCP: 62
- UDP: 44
- DNS: 118
- ICMP: 10
- ARP: 6
- Other: 0
- Protocol imbalance signal: DNS: 118 packets (49.17%)

## Host Concentration
- Source concentration: 10.0.0.5: 52 packets (21.67%)
- Destination concentration: 8.8.8.8: 84 packets (35.0%)

Top source IPs:
- 10.0.0.5: 52 packets
- 10.0.0.8: 41 packets
- 10.0.0.3: 36 packets
- 10.0.0.11: 29 packets

Top destination IPs:
- 8.8.8.8: 84 packets
- 1.1.1.1: 36 packets
- 10.0.1.20: 28 packets
- 10.0.1.30: 22 packets

## Connection Attempt Patterns
- No repeated TCP SYN activity found.

Top destination ports:
- UDP/53: 118 packets
- TCP/443: 54 packets
- TCP/80: 8 packets
- UDP/123: 6 packets

## DNS Activity
- DNS query concentration: api.example.com: 46 queries (38.98%)

Top queried domains:
- api.example.com: 46
- auth.example.com: 32
- assets.example.com: 21
- status.example.com: 9
- cdn.example.com: 7

## Operational Interpretation
This report treats DNS behavior as an observability signal. Repeated queries concentrated around a small number of domains can create avoidable latency or point to resolver, cache, or retry patterns worth reviewing. The capture supports troubleshooting by identifying where DNS activity clusters, not by proving the root cause.

## Recommended Next Steps
- Review DNS TTLs, resolver behavior, and application retry patterns for the most repeated domains.
- Compare DNS query timing with application latency logs.
- Check whether repeated lookups increase during slow page loads or backend response delays.
