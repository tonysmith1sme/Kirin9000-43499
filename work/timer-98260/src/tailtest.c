/* Tail-free discard test: exactly which free pattern makes an order-1
 * posix_timers_cache slab actually go back to the buddy allocator?
 *
 * Usage: tailtest <prefill> <tail> <pushers> [mode]
 *   mode: tail   (default) free only the tail of the prefill + pushers
 *         all    free everything
 *         tail2  free tail*2 + pushers
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAXT 20000

static timer_t g_t[MAXT];
static int g_n;
static timer_t g_pt[256];
static int g_pn;

static void pin5(void)
{
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(5, &s);
    sched_setaffinity(0, sizeof s, &s);
}

static void stats(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char l[512];
    if (!f)
        return;
    while (fgets(l, sizeof l, f)) {
        unsigned a = 0, u = 0, sz = 0, op = 0, pp = 0, as = 0, ns = 0;
        if (strncmp(l, "posix_timers_cache", 18))
            continue;
        if (sscanf(l, "%*s %u %u %u %u %u : tunables %*u %*u %*u "
                      ": slabdata %u %u", &a, &u, &sz, &op, &pp, &as, &ns) == 7)
            printf("  %-16s active=%u objs=%u slabs=%u\n", tag, a, u, ns);
        break;
    }
    fclose(f);
}

static void *mk(void *arg)
{
    int n = (int)(long)arg;
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_NONE;
    pin5();
    for (int i = 0; i < n; i++)
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_t[i]) != 0)
            break;
    g_n = n;
    g_pn = 0;
    return NULL;
}

static void *mk_push(void *arg)
{
    int n = (int)(long)arg;
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_NONE;
    pin5();
    for (int i = 0; i < n; i++)
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_pt[i]) != 0)
            break;
    g_pn = n;
    return NULL;
}

int main(int argc, char **argv)
{
    int pre = argc > 1 ? atoi(argv[1]) : 14000;
    int tail = argc > 2 ? atoi(argv[2]) : 58;
    int push = argc > 3 ? atoi(argv[3]) : 90;
    const char *mode = argc > 4 ? argv[4] : "tail";
    pthread_t th;

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("prefill=%d tail=%d pushers=%d mode=%s\n", pre, tail, push, mode);
    stats("baseline");

    if (pthread_create(&th, NULL, mk, (void *)(long)pre) == 0)
        pthread_join(th, NULL);
    printf("created prefill=%d\n", g_n);
    if (pthread_create(&th, NULL, mk_push, (void *)(long)push) == 0)
        pthread_join(th, NULL);
    stats("filled");

    pin5();
    {
        int n = tail;
        if (!strcmp(mode, "all"))
            n = g_n;
        else if (!strcmp(mode, "tail2") || !strcmp(mode, "tail4"))
            n = tail * ((mode[4] == '2') ? 2 : 4);
        if (n > g_n)
            n = g_n;
        {
            int ok = 0, bad = 0;
            for (int i = g_n - n; i < g_n; i++) {
                if (timer_delete(g_t[i]) == 0)
                    ok++;
                else
                    bad++;
            }
            printf("freed tail=%d (ok=%d err=%d last_errno=%d)\n", n, ok, bad,
                   bad ? errno : 0);
        }
        g_n -= n;
    }
    {
        int ok = 0, bad = 0;
        for (int i = 0; i < g_pn; i++) {
            if (timer_delete(g_pt[i]) == 0)
                ok++;
            else
                bad++;
        }
        printf("freed pushers (ok=%d err=%d last_errno=%d)\n", ok, bad,
               bad ? errno : 0);
        g_pn = 0;
    }

    for (int ms = 0; ms <= 600; ms += 50) {
        char tag[32];
        snprintf(tag, sizeof tag, "t+%dms", ms);
        stats(tag);
        usleep(50000);
    }
    return 0;
}
