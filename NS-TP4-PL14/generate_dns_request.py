
#!/usr/bin/env python3
from scapy.all import IP, UDP, DNS, DNSQR, send

target_domain = 'www.example.com'

Qdsec = DNSQR(qname=target_domain)

dns = DNS(
    id=0xAAAA,      
    qr=0,         
    qdcount=1,
    ancount=0,
    nscount=0,
    arcount=0,
    qd=Qdsec
)

ip = IP(
    dst='10.9.0.53',   
    src='10.9.0.5'   
)


udp = UDP(
    sport=33333,       
    dport=53,        
    chksum=0
)


request = ip / udp / dns

send(request)
