#!/usr/bin/env python3

from scapy.all import *
def print_pkt(pkt):
    pkt.show()
pkt = sniff(iface = 'br-56a704e06a3b', filter='icmp', prn=print_pkt)

# we can put all the interfaces in a list
# e.g. iface = ['br-c93733e9f913', 'enp0s3']
