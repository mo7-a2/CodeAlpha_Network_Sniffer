# CodeAlpha Network Sniffer

A basic network packet sniffer developed in Python using Scapy as part of the CodeAlpha Cyber Security Internship.

## Project Overview

This project captures and analyzes network packets on a specified network interface.

The sniffer extracts useful information from captured packets, including:

* Source and destination IP addresses
* Source and destination MAC addresses
* Network protocols
* Source and destination ports
* Application protocol detection
* DNS queries
* Packet payload size
* Packet capture timestamp
* Packet statistics

## Features

### Packet Capture

Captures live network traffic using Scapy.

### IP Analysis

Displays the source and destination IP addresses of captured packets.

### MAC Address Analysis

Displays the source and destination MAC addresses from the Ethernet layer.

### Protocol Detection

Identifies common protocols such as:

* TCP
* UDP
* Other IP protocols

Unknown IP protocols are displayed using their protocol name when available.

### DNS Detection

Detects DNS traffic and identifies DNS queries.

Example:

```text
Application      : DNS
DNS Query        : www.google.com
```

### Port Analysis

Displays source and destination ports for TCP and UDP packets.

### Payload Analysis

Displays the size of the Raw payload when available.

### Capture Statistics

At the end of the capture, the program displays:

```text
CAPTURE SUMMARY

Total Packets : 20
TCP           : 0
UDP           : 20
Other         : 0
```

## Technologies Used

* Python 3
* Scapy
* Linux / Parrot Security OS
* VMware

## Requirements

* Python 3
* Scapy
* Root privileges for packet capture

Install the required Python package with:

```bash
pip install -r requirements.txt
```

## Usage

The program uses a fixed network interface name in `network_sniffer.py`. Find the
interfaces available on your Linux system with:

```bash
ip link
```

Choose the interface you want to capture from, then replace both occurrences of
`ens33` in `network_sniffer.py` with that interface name: the interface shown in
the program header and the `iface` value passed to `sniff()`.

Run the sniffer with:

```bash
sudo python3 network_sniffer.py
```

## Example Output

```text
============================================================
Packet #20
============================================================
Time             : 2026-09-14 22:40:52
Source IP        : 192.168.215.134
Destination IP   : 192.168.215.2
Source MAC       : 00:0c:29:08:58:ff
Destination MAC  : 00:50:56:fe:96:bf
Protocol         : UDP
Application      : DNS
Source Port      : 56036
Destination Port : 53
DNS Query        : www.google.com
Payload Size     : 0 bytes
```

## Project Structure

```text
CodeAlpha_Network_Sniffer/
│
├── network_sniffer.py
├── requirements.txt
└── README.md
```

## Internship Task

This project was developed as **Task 1: Basic Network Sniffer** for the CodeAlpha Cyber Security Internship.

The project focuses on capturing network traffic, analyzing packet structures, identifying protocols, and understanding basic network flow.

## Disclaimer

This tool is intended for educational purposes and authorized network analysis only.

Only capture network traffic on systems and networks where you have permission to perform monitoring.
