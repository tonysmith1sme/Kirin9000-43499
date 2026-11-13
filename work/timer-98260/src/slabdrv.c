/* 验证：能否用 timer_create/timer_delete 双向驱动 posix_timers_cache，
 * 并观察 kmalloc-256 的 slabdata 变化（/proc/slabinfo 对 uid2000 可读）。 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void stat_line(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[512];
    if (!f) {
        perror("slabinfo");
        return;
    }
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "posix_timers_cache ", 19) ||
            !strncmp(line, "kmalloc-256 ", 12) ||
            !strncmp(line, "kmalloc-512 ", 12))
            printf("%-6s %s", tag, line);
    }
    fclose(f);
}

#define N 400
static timer_t t[N];

int main(int argc, char **argv)
{
    struct sigevent sev;
    int i, ok = 0;
    int n = (argc > 1) ? atoi(argv[1]) : N;

    if (n > N)
        n = N;
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_NONE;      /* 不投递信号，纯分配 k_itimer */

    stat_line("base");
    for (i = 0; i < n; i++)
        if (timer_create(CLOCK_MONOTONIC, &sev, &t[i]) == 0)
            ok++;
    printf("created %d/%d\n", ok, n);
    stat_line("alloc");
    for (i = 0; i < n; i++)
        if (t[i])
            timer_delete(t[i]);
    stat_line("free");
    return 0;
}
