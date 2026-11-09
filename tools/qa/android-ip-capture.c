/* Capture IP packets inside an isolated Android QA emulator. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum { SNAPLEN = 2048, MAX_BYTES = 32 * 1024 * 1024, LINKTYPE_RAW = 101 };
static volatile sig_atomic_t stopped;

static void stop_capture(int signal_number) {
    (void)signal_number;
    stopped = 1;
}

int main(int argc, char **argv) {
    char *end = NULL;
    long seconds = argc == 3 ? strtol(argv[2], &end, 10) : 0;
    if (argc != 3 || seconds < 1 || seconds > 900 || *end) {
        fprintf(stderr, "Usage: android-ip-capture <new.pcap> <seconds 1..900>\n");
        return 2;
    }

    int capture = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (capture < 0) {
        perror("packet socket");
        return 1;
    }
    int fd = open(argv[1], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    FILE *output = fd >= 0 ? fdopen(fd, "wb") : NULL;
    if (!output) {
        perror("capture output");
        close(capture);
        if (fd >= 0) close(fd);
        return 1;
    }

    /* Android ABIs are little-endian. 0x00040002 encodes version 2.4. */
    const uint32_t header[] = {0xa1b2c3d4, 0x00040002, 0, 0, SNAPLEN, LINKTYPE_RAW};
    int failed = fwrite(header, sizeof(header), 1, output) != 1 || fflush(output) != 0;
    signal(SIGINT, stop_capture);
    signal(SIGTERM, stop_capture);
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) failed = 1;
    if (!failed) fprintf(stderr, "capture_ready pid=%ld\n", (long)getpid());

    size_t bytes = sizeof(header);
    unsigned int packets = 0;
    int capped = 0;
    struct pollfd poll_capture = {.fd = capture, .events = POLLIN};
    while (!stopped && !failed) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            failed = 1;
            break;
        }
        if (now.tv_sec - start.tv_sec >= seconds) break;

        int ready = poll(&poll_capture, 1, 250);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0 || (ready > 0 && !(poll_capture.revents & POLLIN))) {
            failed = 1;
            break;
        }
        if (!ready) continue;

        unsigned char packet[SNAPLEN];
        struct sockaddr_ll address;
        socklen_t length = sizeof(address);
        ssize_t received = recvfrom(capture, packet, sizeof(packet), MSG_TRUNC,
                                    (struct sockaddr *)&address, &length);
        if (received < 0 && errno == EINTR) continue;
        if (received < 0) {
            failed = 1;
            break;
        }
        if (address.sll_protocol != htons(ETH_P_IP) &&
            address.sll_protocol != htons(ETH_P_IPV6)) continue;

        struct timeval timestamp;
        if (gettimeofday(&timestamp, NULL) != 0) {
            failed = 1;
            break;
        }
        uint32_t stored = received > SNAPLEN ? SNAPLEN : (uint32_t)received;
        const uint32_t record[] = {
            (uint32_t)timestamp.tv_sec, (uint32_t)timestamp.tv_usec, stored, (uint32_t)received
        };
        if (bytes + sizeof(record) + stored >= MAX_BYTES) {
            capped = 1;
            break;
        }
        failed = fwrite(record, sizeof(record), 1, output) != 1 ||
                 fwrite(packet, 1, stored, output) != stored || fflush(output) != 0;
        bytes += sizeof(record) + stored;
        packets++;
    }

    struct tpacket_stats stats;
    socklen_t length = sizeof(stats);
    int has_stats = getsockopt(capture, SOL_PACKET, PACKET_STATISTICS, &stats, &length) == 0;
    if (fclose(output) != 0) failed = 1;
    close(capture);
    fprintf(stderr, "packets=%u bytes=%zu dropped=%d capped=%d\n",
            packets, bytes, has_stats ? (int)stats.tp_drops : -1, capped);
    return failed ? 1 : 0;
}
