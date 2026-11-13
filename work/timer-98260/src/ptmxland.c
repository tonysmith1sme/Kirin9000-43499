/* ptmx landing probe -- answer two questions empirically:
 *   1) which kmalloc cache does a tty flip buffer of N bytes land in?
 *   2) what is the object size class / slab order there?
 *
 * Usage: ptmxland <bytes> [count] [mode]
 *   mode: write (default) | open   (open = open only, no write, control group)
 * Prints per-cache slabinfo delta (active/num/slabs).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAXN 600
#define MAXL 600
static char A[MAXN][MAXL], B[MAXN][MAXL];
static char NA[MAXN][96];

static int parse(char buf[MAXN][MAXL], char nm[MAXN][96], long *act, long *num,
                 long *slab)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    int n = 0;
    if (!f)
        return 0;
    while (n < MAXN && fgets(buf[n], MAXL, f)) {
        unsigned a, u, sz, op, pp, as, ns;
        char s[96];
        if (buf[n][0] == '#')
            continue;
        if (sscanf(buf[n], "%95s %u %u %u %u %u : tunables %*u %*u %*u "
                            ": slabdata %u %u", s, &a, &u, &sz, &op, &pp, &as,
                   &ns) == 8) {
            snprintf(nm[n], sizeof nm[0], "%s", s);
            act[n] = (long)a;
            num[n] = (long)u;
            slab[n] = (long)ns;
        } else {
            nm[n][0] = 0;
            act[n] = num[n] = slab[n] = -1;
        }
        n++;
    }
    fclose(f);
    return n;
}

static long ACT[MAXN], NUM[MAXN], SLB[MAXN], A2[MAXN], N2[MAXN], S2[MAXN];

int main(int argc, char **argv)
{
    int bytes = argc > 1 ? atoi(argv[1]) : 192;
    int n = argc > 2 ? atoi(argv[2]) : 200;
    const char *mode = argc > 3 ? argv[3] : "write";
    static int fd[2048];
    char buf[8192];
    int i, ok = 0, nb, na;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(buf, 0x41, sizeof buf);
    if (n > 2000)
        n = 2000;
    if (bytes > 8192)
        bytes = 8192;

    nb = parse(A, NA, ACT, NUM, SLB);

    for (i = 0; i < n; i++) {
        int f = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        if (f < 0)
            break;
        fd[ok++] = f;
        if (!strcmp(mode, "write")) {
            if (write(f, buf, bytes) != bytes)
                break;
        }
    }
    usleep(200000);

    na = parse(B, NA, A2, N2, S2);
    printf("mode=%s bytes=%d want=%d ok=%d errno=%d\n", mode, bytes, n, ok,
           ok < n ? errno : 0);
    for (i = 0; i < nb && i < na; i++) {
        if (!NA[i][0])
            continue;
        if (ACT[i] != A2[i] || NUM[i] != N2[i] || SLB[i] != S2[i]) {
            printf("  %-24s active %6ld -> %6ld  objs %6ld -> %6ld  slabs %5ld"
                   " -> %5ld   | %s", NA[i], ACT[i], A2[i], NUM[i], N2[i],
                   SLB[i], S2[i], B[i]);
        }
    }
    /* keep them open so the objects stay live; caller can kill us */
    if (argc > 4 && !strcmp(argv[4], "hold")) {
        printf("holding %d fds, ^C to release\n", ok);
        for (;;)
            pause();
    }
    for (i = 0; i < ok; i++)
        close(fd[i]);
    return 0;
}
