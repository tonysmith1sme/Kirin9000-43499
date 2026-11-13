/* 98260 ??????????????per-syscall ?????slabinfo diff
 * ???: media <mode> <count> <bytes>
 *   mode = perf | ptmx | pipe | xattr | mq
 * ??????????? + ?????????"?????? slab ??????
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
typedef int mqd_t;
extern mqd_t mq_open(const char *name, int flags, ...);
extern int mq_send(mqd_t mqd, const char *msg, size_t len, unsigned prio);
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <linux/perf_event.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#define MAXL 512
#define MAXN 420
static char A[MAXN][MAXL], B[MAXN][MAXL];

static int load(char buf[MAXN][MAXL])
{
    FILE *f = fopen("/proc/slabinfo", "r");
    int n = 0;
    if (!f)
        return 0;
    while (n < MAXN && fgets(buf[n], MAXL, f))
        if (buf[n][0] != '#')
            n++;
    fclose(f);
    return n;
}

static void nam(const char *l, char *o, int sz)
{
    int i = 0;
    while (l[i] && l[i] != ' ' && i < sz - 1) {
        o[i] = l[i];
        i++;
    }
    o[i] = 0;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "perf";
    int n = argc > 2 ? atoi(argv[2]) : 500;
    int bytes = argc > 3 ? atoi(argv[3]) : 192;
    static int fd[2048];
    char buf[8192];
    int i, nb, na, ok = 0, rc = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(buf, 0x41, sizeof buf);
    if (n > 2000)
        n = 2000;
    if (bytes > 8192)
        bytes = 8192;

    nb = load(A);

    if (!strcmp(mode, "perf")) {
        struct perf_event_attr pe;
        for (i = 0; i < n; i++) {
            memset(&pe, 0, sizeof pe);
            pe.type = PERF_TYPE_SOFTWARE;
            pe.size = sizeof pe;
            pe.config = PERF_COUNT_SW_CPU_CLOCK;
            rc = (int)syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0);
            if (rc < 0)
                break;
            fd[ok++] = rc;
        }
    } else if (!strcmp(mode, "ptmx")) {
        for (i = 0; i < n; i++) {
            rc = open("/dev/ptmx", O_RDWR | O_NOCTTY);
            if (rc < 0)
                break;
            fd[ok++] = rc;
            if (write(rc, buf, bytes) != bytes)
                break;
        }
    } else if (!strcmp(mode, "pipe")) {
        for (i = 0; i < n; i++) {
            int p[2];
            if (pipe(p) < 0)
                break;
            fcntl(p[0], F_SETPIPE_SZ, 4096);
            if (write(p[1], buf, bytes) != bytes)
                break;
            fd[2 * ok] = p[0];
            fd[2 * ok + 1] = p[1];
            ok++;
        }
    } else if (!strcmp(mode, "xattr")) {
        char path[128];
        for (i = 0; i < n; i++) {
            snprintf(path, sizeof path, "/data/local/tmp/.xa%d", i);
            rc = open(path, O_CREAT | O_RDWR, 0600);
            if (rc < 0)
                break;
            fd[ok++] = rc;
            if (fsetxattr(rc, "user.x", buf, bytes, 0) < 0)
                break;
        }
    }

    na = load(B);
    printf("mode=%s n=%d bytes=%d ok=%d errno=%d\n", mode, n, bytes, ok,
           ok < n ? errno : 0);
    for (i = 0; i < nb && i < na; i++) {
        if (strcmp(A[i], B[i])) {
            char nm[64];
            nam(A[i], nm, sizeof nm);
            printf("  %-22s %s", nm, B[i]);
        }
    }
    return 0;
}
