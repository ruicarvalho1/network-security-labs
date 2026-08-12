from scapy.all import IP, ICMP, send
import time

target = "8.8.8.8"   
max_hops = 30
delay_between = 0.2     

for ttl in range(1, max_hops + 1):
    a = IP(dst=target, ttl=ttl)
    b = ICMP()
    send(a/b)
    print(f"Sent packet to {target} with TTL={ttl}")
    time.sleep(delay_between)
