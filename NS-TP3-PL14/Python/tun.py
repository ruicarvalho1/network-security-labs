import fcntl
import struct
import os
from scapy.all import *
from time import time

TUNSETIFF = 0x400454ca
IFF_TUN   = 0x0001
IFF_TAP   = 0x0002
IFF_NO_PI = 0x1000

# Create the tun interface
tun = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack('16sH', b'carvalho%d', IFF_TUN | IFF_NO_PI)
ifname_bytes = fcntl.ioctl(tun, TUNSETIFF, ifr)

# Get the interface name
ifname = ifname_bytes.decode('UTF-8')[:16].strip("\x00")
print("Interface Name: {}".format(ifname))

os.system("ip addr add 192.168.53.99/24 dev {}".format(ifname))
os.system("ip link set dev {} up".format(ifname))

while True:
    packet = os.read(tun, 2048)
    if packet:
        ip = IP(packet)
        print(ip.summary())

        if ip.haslayer(ICMP) and ip[ICMP].type == 8:
            print("ICMP request received from:", ip.src)

            newip = IP(src="1.2.3.4", dst=ip.src)
            newicmp = ICMP(type=0, id=ip[ICMP].id, seq=ip[ICMP].seq)
            newpkt = newip / newicmp / ip[Raw].load

            os.write(tun, bytes(newpkt))
            print("ICMP echo reply sent to:", ip.src)
