from scapy.all import *

def print_pkt(pkt):
    pkt.show()

pkt = sniff(iface='br-56a704e06a3b', filter='tcp && src host 10.9.0.5 && dst port 23', prn=print_pkt)
