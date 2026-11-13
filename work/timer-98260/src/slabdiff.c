/* 全表 diff：2000 次 timer_create 前后，/proc/slabinfo 哪些 cache 变了 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAXL 520
#define MAXN 1200
static char base[MAXN][MAXL];
static char now_[MAXN][MAXL];
static int nb;

static int load(char buf[MAXN][MAXL])
{
    FILE *f = fopen("/proc/slabinfo", "r");
    int n = 0;
    if (!f)
        return 0;
    while (n < MAXN && fgets(buf[n], MAXL, f)) {
        if (buf[n][0] != '#')
            n++;
    }
    fclose(f);
    return n;
}

static void name_of(const char *line, char *out, int sz)
{
    int i = 0;
    while (line[i] && line[i] != ' ' && i < sz - 1) {
        out[i] = line[i];
        i++;
    }
    out[i] = 0;
}

int main(int argc, char **argv)
{
    static timer_t t[4000];
    struct sigevent sev;
    int i, n, ok = 0, cnt = (argc > 1) ? atoi(argv[1]) : 2000;
    int clk = (argc > 2) ? atoi(argv[2]) : CLOCK_MONOTONIC;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_NONE;
    if (cnt > 4000)
        cnt = 4000;

    nb = load(base);
    for (i = 0; i < cnt; i++)
        if (timer_create(clk, &sev, &t[i]) == 0)
            ok++;
    n = load(now_);
    printf("timers created=%d clk=%d ; slabinfo lines %d -> %d\n", ok, clk, nb, n);
    for (i = 0; i < nb && i < n; i++) {
        if (strcmp(base[i], now_[i])) {
            char nm[64];
            name_of(base[i], nm, sizeof nm);
            printf("CHANGED %-24s\n   was: %s   now: %s", nm, base[i], now_[i]);
        }
    }
    for (i = 0; i < cnt; i++)
        if (t[i])
            timer_delete(t[i]);
    return 0;
}
