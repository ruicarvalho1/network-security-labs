#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/ip_icmp.h>
#include <string.h>

int main() {
    int sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int enable = 1;
    setsockopt(sockfd, IPPROTO_IP, IP_HDRINCL, &enable, sizeof(enable));

    unsigned char packet[28] = {0};
    packet[0] = (4 << 4) | 5; // Version=4, IHL=5
    packet[8] = 1; // TTL
    packet[9] = IPPROTO_ICMP; // Protocol
    unsigned short len = htons(20);
    memcpy(packet + 2, &len, 2);

    int ip_header_len = 20;
    struct icmphdr *icmp = (struct icmphdr *)(packet + ip_header_len);
    icmp->type = ICMP_ECHO;
    icmp->code = 0;
    icmp->un.echo.id = htons(1234);
    icmp->un.echo.sequence = htons(1);
    icmp->checksum = 0;

    unsigned short checksum_icmp(unsigned short *buf, int len) {
        unsigned int sum = 0;
        for (; len > 1; len -= 2)
            sum += *buf++;
        if (len == 1)
            sum += *(unsigned char *)buf;
        while (sum >> 16)
            sum = (sum & 0xFFFF) + (sum >> 16);
        return (unsigned short)(~sum);
    }

    icmp->checksum = checksum_icmp((unsigned short *)icmp, sizeof(struct icmphdr));
    unsigned short total_len = htons(ip_header_len + sizeof(struct icmphdr));
    memcpy(packet + 2, &total_len, 2);

    inet_pton(AF_INET, "1.2.3.4", packet + 12); // Spoofed Source IP
    inet_pton(AF_INET, "10.9.8.5", packet + 16); // Destination IP

    struct sockaddr_in dest;
    dest.sin_family = AF_INET;
    inet_pton(AF_INET, "10.9.8.5", &dest.sin_addr);

    sendto(sockfd, packet, ip_header_len + sizeof(struct icmphdr), 0, (struct sockaddr *)&dest, sizeof(dest));
    close(sockfd);
}

