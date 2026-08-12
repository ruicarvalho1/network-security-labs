#!/usr/bin/env python3
from scapy.all import sniff, send, IP, ICMP



def on_pkt(pkt):
    if IP in pkt and ICMP in pkt and pkt[ICMP].type == 8:
        a = IP()
        a.src = pkt[IP].dst
        a.dst = pkt[IP].src

        b = ICMP()
        b.type = 0
        b.id = pkt[ICMP].id
        b.seq = pkt[ICMP].seq


        p = a / b
        send(p)

sniff(iface='br-ffb899a27430', filter="icmp", prn=on_pkt, store=0)
