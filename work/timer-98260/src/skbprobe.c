/* skb ???????????????????????????????????? cache ??*/
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

static void sh(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char l[512];
    if (!f)
        return;
    while (fgets(l, sizeof l, f))
        if (!strncmp(l, "kmalloc-256 ", 12) || !strncmp(l, "kmalloc-512 ", 12) ||
            !strncmp(l, "kmalloc-1k ", 11) || !strncmp(l, "kmalloc-2k ", 11) ||
            !strncmp(l, "skbuff_head_cache", 17))
            printf("%-7s %s", tag, l);
    fclose(f);
}

int main(int argc, char **argv)
{
    int n = (argc > 1) ? atoi(argv[1]) : 2000;
    int len = (argc > 2) ? atoi(argv[2]) : 192;
    char buf[4096];
    int fd[2], i, ok = 0, r;
    int sz = 8 << 20;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(buf, 0x41, sizeof buf);
    if (len > 4096)
        len = 4096;
    sh("base");
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fd) < 0) {
        perror("socketpair");
        return 1;
    }
    setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
    setsockopt(fd[1], SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
    for (i = 0; i < n; i++) {
        r = (int)send(fd[0], buf, len, 0);
        if (r == len)
            ok++;
    }
    printf("len=%d sent_ok=%d/%d errno_last=%d\n", len, ok, n, r < 0 ? errno : 0);
    sh("after");
    return 0;
}
