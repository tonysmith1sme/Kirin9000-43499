/* 98260 跨 cache 回收验证：
 *   1) 12000 timer_create 灌满 posix_timers_cache
 *   2) 全部 timer_delete（RCU 延迟释放）-> 轮询 /proc/slabinfo 等页回 buddy
 *   3) 大量 AF_UNIX dgram(192B) -> skb head 落 kmalloc-512(order-2)
 *   4) 看 kmalloc-512 slabdata 是否增长 = 成功接管刚还回去的页
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static long cache_slabs(const char *name)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char l[512], nm[64];
    long sd = -1;
    if (!f)
        return -1;
    while (fgets(l, sizeof l, f)) {
        if (strncmp(l, name, strlen(name)) || l[strlen(name)] != ' ')
            continue;
        /* ... objsize objperslab pagesperslab : ... slabdata X Y Z */
        {
            char *p = strstr(l, "slabdata");
            if (p)
                sd = atol(p + 8);
        }
        break;
    }
    (void)nm;
    fclose(f);
    return sd;
}

#define NT 12000
static timer_t t[NT];

int main(int argc, char **argv)
{
    struct sigevent sev;
    struct rlimit rl = { 4096, 4096 };
    int pairs = (argc > 1) ? atoi(argv[1]) : 400;
    int per = (argc > 2) ? atoi(argv[2]) : 8;
    static int fd[1024];
    char buf[192];
    int i, j, nsp = 0, ok = 0, ms;
    long p0, p1, let;

    setvbuf(stdout, NULL, _IONBF, 0);
    setrlimit(RLIMIT_NOFILE, &rl);
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_NONE;
    memset(buf, 0x41, sizeof buf);
    if (pairs > 500)
        pairs = 500;

    p0 = cache_slabs("posix_timers_cache");
    let = cache_slabs("kmalloc-512");
    printf("base   posix_slabs=%ld kmalloc512_slabs=%ld\n", p0, let);

    for (i = 0; i < NT; i++)
        if (timer_create(CLOCK_MONOTONIC, &sev, &t[i]) == 0)
            ok++;
    printf("alloc  timers=%d posix_slabs=%ld\n", ok,
           cache_slabs("posix_timers_cache"));

    for (i = 0; i < NT; i++)
        if (t[i])
            timer_delete(t[i]);

    /* 等 RCU 释放 + SLUB 丢弃空 slab */
    p1 = p0;
    for (ms = 0; ms < 400; ms += 10) {
        usleep(10000);
        p1 = cache_slabs("posix_timers_cache");
        if (p1 <= p0 + 8)
            break;
    }
    printf("freed  after %dms posix_slabs=%ld  kmalloc512_slabs=%ld\n", ms, p1,
           cache_slabs("kmalloc-512"));

    for (i = 0; i < pairs; i++) {
        int tf[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, tf) < 0)
            break;
        fd[2 * nsp] = tf[0];
        fd[2 * nsp + 1] = tf[1];
        for (j = 0; j < per; j++)
            send(tf[0], buf, sizeof buf, 0);
        nsp++;
    }
    printf("spray  pairs=%d msgs=%d posix_slabs=%ld kmalloc512_slabs=%ld\n",
           nsp, nsp * per, cache_slabs("posix_timers_cache"),
           cache_slabs("kmalloc-512"));
    sleep(1);
    printf("later  posix_slabs=%ld kmalloc512_slabs=%ld\n",
           cache_slabs("posix_timers_cache"), cache_slabs("kmalloc-512"));
    return 0;
}
