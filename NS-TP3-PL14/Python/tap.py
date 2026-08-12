#!/usr/bin/env python3
import fcntl, struct, os
from scapy.all import *

TUNSETIFF = 0x400454ca
IFF_TAP   = 0x0002
IFF_NO_PI = 0x1000

# Cria a interface TAP
tap = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack('16sH', b'tap0', IFF_TAP | IFF_NO_PI)
ifname_bytes = fcntl.ioctl(tap, TUNSETIFF, ifr)
ifname = ifname_bytes.decode('utf-8')[:16].strip("\x00")
print("Interface Name:", ifname)

# Configura a interface TAP
os.system(f"ip addr add 192.168.53.99/24 dev {ifname}")
os.system(f"ip link set dev {ifname} up")

FAKE_MAC = "aa:bb:cc:dd:ee:ff"

while True:
    packet = os.read(tap, 2048)
    if packet:
        print("--------------------------------")
        ether = Ether(packet)
        print(ether.summary())

        # Se for um pedido ARP, envia uma resposta falsa
        if ether.haslayer(ARP) and ether[ARP].op == 1:
            arp = ether[ARP]
            newether = Ether(dst=ether.src, src=FAKE_MAC)
            newarp = ARP(op=2, hwsrc=FAKE_MAC, psrc=arp.pdst,
                         hwdst=ether.src, pdst=arp.psrc)
            newpkt = newether / newarp
            print("***** Fake response:", newpkt.summary())
            os.write(tap, bytes(newpkt))
