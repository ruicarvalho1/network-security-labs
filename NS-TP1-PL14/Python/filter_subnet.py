from scapy.all import *

def print_pkt(pkt):
    pkt.show()

pkt = sniff(iface='br-56a704e06a3b', filter='net 128.230.0.0/16', prn=print_pkt)
