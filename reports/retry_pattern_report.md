# Network Strain Report

## Executive Summary
This example packet capture shows high system strain driven by repeated TCP SYN attempts and destination concentration. Traffic clusters around one backend endpoint while connection attempts repeat, which may indicate retry behavior, backend saturation, routing issues, or another condition that deserves operational review.

## Capture Overview
- Source file: synthetic retry-pattern scenario
- Total packets: 310
- Capture duration: 45.0 seconds
- Packets per second: 6.89
- Unique source IPs: 7
- Unique destination IPs: 5

## System Strain Index
- Score: 82/100
- Risk level: High
- Primary drivers:
  - High source IP concentration
  - Traffic clustered around a small number of destinations
  - Elevated TCP SYN attempts
  - Protocol imbalance

## Protocol Mix
- TCP: 232
- UDP: 30
- DNS: 34
- ICMP: 8
- ARP: 6
- Other: 0
- Protocol imbalance signal: TCP: 232 packets (74.84%)

## Host Concentration
- Source concentration: 10.0.0.5: 176 packets (56.77%)
- Destination concentration: 10.0.1.40: 188 packets (60.65%)

Top source IPs:
- 10.0.0.5: 176 packets
- 10.0.0.8: 42 packets
- 10.0.0.3: 31 packets
- 10.0.0.9: 24 packets

Top destination IPs:
- 10.0.1.40: 188 packets
- 10.0.1.20: 42 packets
- 8.8.8.8: 34 packets
- 10.0.1.10: 22 packets

## Connection Attempt Patterns
TCP SYN activity and repeated connection attempts:
- 10.0.1.40: 64 SYN packets
- 10.0.1.20: 12 SYN packets

Top destination ports:
- TCP/443: 152 packets
- TCP/80: 42 packets
- UDP/53: 34 packets
- TCP/8080: 26 packets

Unusual port activity:
- TCP/8080: 26 packets

## DNS Activity
- DNS query concentration: api.example.com: 16 queries (47.06%)

Top queried domains:
- api.example.com: 16
- auth.example.com: 8
- backend.example.com: 6
- status.example.com: 4

## Operational Interpretation
This report treats repeated connection attempts as a packet-level strain signal. A high number of SYN packets aimed at a small set of destinations may reflect connection retry behavior or an endpoint that is not responding normally. This does not diagnose the cause, but it gives operators a focused pattern to compare against application logs, load balancer telemetry, and backend health metrics.

## Recommended Next Steps
- Review backend response behavior for the top destination receiving repeated SYN packets.
- Compare retry timing with application error logs, load balancer metrics, and deployment events.
- Check whether connection attempts are followed by completed sessions or repeated timeouts.
- Validate whether traffic to TCP/8080 is expected for this environment.
