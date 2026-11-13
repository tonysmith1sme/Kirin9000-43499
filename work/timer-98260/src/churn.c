/* Measure background slab churn (how fast the rest of the system allocates new
 * slab pages) -- this decides whether a freed order-1 block can survive the few
 * milliseconds between "SLUB discards it" and "our spray allocates a slab".
 *
 * Usage: churn <ms> [samples]
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAXL 128
static char cur[MAXL][512], prv[MAXL][512];
static char nm[MAXL][64];

static int load(char buf[MAXL][512])
{
    FILE *f = fopen("/proc/slabinfo", "r");
    int n = 0;
    if (!f)
        return 0;
    while (n < MAXL && fgets(buf[n], 512, f)) {
        if (buf[n][0] == '#')
            continue;
        if (sscanf(buf[n], "%63s", nm[n]) != 1)
            continue;
        n++;
    }
    fclose(f);
    return n;
}

static long slabs_of(const char *l)
{
    const char *p = strstr(l, ": slabdata");
    return p ? atol(p + 10) : -1;
}

int main(int argc, char **argv)
{
    int ms = argc > 1 ? atoi(argv[1]) : 1000;
    int samples = argc > 2 ? atoi(argv[2]) : 3;
    struct timespec a, b;

    setvbuf(stdout, NULL, _IONBF, 0);
    for (int s = 0; s < samples; s++) {
        int n1 = load(cur);
        long t0 = 0, t1 = 0, up = 0, down = 0;
        clock_gettime(CLOCK_MONOTONIC, &a);
        usleep(ms * 1000);
        memcpy(prv, cur, sizeof prv);
        load(cur);
        clock_gettime(CLOCK_MONOTONIC, &b);
        for (int i = 0; i < n1 && i < MAXL; i++) {
            long x = slabs_of(prv[i]), y = slabs_of(cur[i]);
            if (x < 0 || y < 0)
                continue;
            t0 += x;
            t1 += y;
            if (y > x)
                up += y - x;
            else
                down += x - y;
        }
        printf("sample%d: %dms total slabs %ld -> %ld (%+ld) up=%ld down=%ld\n",
               s, ms, t0, t1, t1 - t0, up, down);
    }
    return 0;
}
