// Does a queued AF_UNIX datagram of 7872 bytes really land in kmalloc-8k?
// Queues N datagrams, then prints the relevant slabinfo lines, then holds them
// (so the caller can re-read slabinfo while they are alive).
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void show(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[512];
    printf("--- %s ---\n", tag);
    if (!f) {
        printf("slabinfo unreadable\n");
        return;
    }
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "kmalloc-8k ", 11) ||
            !strncmp(line, "kmalloc-4k ", 11) ||
            !strncmp(line, "kmalloc-16k ", 12) ||
            !strncmp(line, "kmalloc-2k ", 11))
            printf("%s", line);
    }
    fclose(f);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    int nsock = argc > 1 ? atoi(argv[1]) : 128;
    int per = argc > 2 ? atoi(argv[2]) : 40;
    static char buf[7872];
    int fds[512], nf = 0, sent = 0;

    memset(buf, 0x5a, sizeof(buf));
    show("before");

    for (int i = 0; i < nsock && nf + 2 < 512; i++) {
        int sv[2], snd = 1 << 20;
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
            break;
        setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        fds[nf++] = sv[0];
        fds[nf++] = sv[1];
        for (int k = 0; k < per; k++) {
            if (send(sv[0], buf, sizeof(buf), MSG_DONTWAIT | MSG_NOSIGNAL) !=
                (ssize_t)sizeof(buf))
                break;
            sent++;
        }
    }
    printf("queued %d datagrams over %d sockets\n", sent, nf / 2);
    show("after");

    if (argc > 3 && !strcmp(argv[3], "hold")) {
        sleep(25);
        show("still-held");
    }
    return 0;
}
