#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/socket.h>

int main() {
    int sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int enable = 1;
    setsockopt(sockfd, IPPROTO_IP, IP_HDRINCL, &enable, sizeof(enable));

    unsigned char packet[20] = {0};
    packet[0] = (4 << 4) | 5; // Version=4, IHL=5
    packet[8] = 64;           // TTL
    packet[9] = IPPROTO_ICMP; // Protocol

    unsigned short len = htons(20);
    memcpy(packet + 2, &len, 2);

    inet_pton(AF_INET, "1.2.3.4", packet + 12); // Spoofed Source IP
    inet_pton(AF_INET, "10.9.8.5", packet + 16); // Destination IP

    struct sockaddr_in dest = {0};
    dest.sin_family = AF_INET;
    inet_pton(AF_INET, "10.9.8.5", &dest.sin_addr);

    sendto(sockfd, packet, sizeof(packet), 0, (struct sockaddr *)&dest, sizeof(dest));
    close(sockfd);
}

