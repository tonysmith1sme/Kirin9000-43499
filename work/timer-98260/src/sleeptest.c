/* Does usleep()/nanosleep() work after pinning to CPU 5 in this environment? */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static void pin5(void)
{
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(5, &s);
    sched_setaffinity(0, sizeof s, &s);
}

int main(int argc, char **argv)
{
    int pin = argc > 1 ? atoi(argv[1]) : 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (pin)
        pin5();
    printf("pin=%d, usleep(20000) x3\n", pin);
    for (int i = 0; i < 3; i++) {
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        usleep(20000);
        clock_gettime(CLOCK_MONOTONIC, &b);
        printf("  usleep %d done in %ldms\n", i,
               (long)((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000));
    }
    printf("nanosleep direct\n");
    for (int i = 0; i < 3; i++) {
        struct timespec req = { 0, 20000000 }, rem;
        int rc = nanosleep(&req, &rem);
        printf("  nanosleep %d rc=%d rem=%ld.%09ld\n", i, rc, (long)rem.tv_sec,
               rem.tv_nsec);
    }
    return 0;
}

