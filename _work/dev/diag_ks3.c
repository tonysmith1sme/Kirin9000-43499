#define _GNU_SOURCE
#define __ARM 1
#include <linux/futex.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "kernelsnitch/timeutils.h"

#define ID 128
#define APPENDED 4096

static volatile unsigned char *inc;
static volatile int stop_waiters;

static long fl(long op, unsigned int *a, unsigned int v) {
  return syscall(SYS_futex, a, op, v, NULL, NULL, 0);
}

static void *waiter(void *arg) {
  (void)arg;
  while (!stop_waiters)
    fl(FUTEX_WAIT_PRIVATE, (unsigned int *)&inc[ID], 0);
  return NULL;
}

static size_t measure(size_t addr, unsigned int v) {
  size_t t[64];
  for (int i = 0; i < 64; i++) {
    sched_yield();
    size_t a = rdtsc_begin();
    fl(FUTEX_WAKE_PRIVATE, (unsigned int *)addr, v);
    size_t b = rdtsc_end();
    t[i] = b - a;
  }
  for (int i = 0; i < 64; i++)
    for (int j = i + 1; j < 64; j++)
      if (t[j] < t[i]) { size_t s = t[i]; t[i] = t[j]; t[j] = s; }
  return (t[0] + t[1] + t[2] + t[3]) / 4;
}

static int threads(void) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  int n = -1;
  if (!f) return -1;
  while (fgets(line, sizeof(line), f))
    if (!strncmp(line, "Threads:", 8)) n = atoi(line + 8);
  fclose(f);
  return n;
}

int main(void) {
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(0, &set);
  sched_setaffinity(0, sizeof(set), &set);

  inc = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  size_t region = 1UL << 20;
  unsigned char *futs = mmap(0, region, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);

  pthread_t th[APPENDED];
  int created = 0;
  for (int i = 0; i < APPENDED; i++)
    if (pthread_create(&th[i], NULL, waiter, NULL) == 0) created++;
  usleep(500000);
  printf("[pile] created=%d live_threads=%d\n", created, threads());

  printf("[val0] piled=%zu empty=%zu\n", measure((size_t)&inc[ID], 0),
         measure((size_t)&futs[0], 0));
  printf("[val1] piled=%zu empty=%zu (wakes waiters)\n",
         measure((size_t)&inc[ID], 1), measure((size_t)&futs[8], 1));
  usleep(200000);
  printf("[live] after val1 threads=%d\n", threads());

  /* find slow candidates with val=0 inside 1MB */
  size_t n = region / 8, hist = 0;
  size_t top[6] = {0}, top_t[6] = {0};
  for (size_t i = 1; i < n; i++) {
    size_t a = (size_t)&futs[i * 8];
    size_t t = measure(a, 0);
    if (t > 500) hist++;
    for (int k = 0; k < 6; k++)
      if (t > top_t[k]) {
        for (int m = 5; m > k; m--) { top[m] = top[m - 1]; top_t[m] = top_t[m - 1]; }
        top[k] = a; top_t[k] = t;
        break;
      }
  }
  printf("[scan] >500 ticks: %zu of %zu\n", hist, n - 1);
  for (int k = 0; k < 6; k++) {
    if (!top[k]) continue;
    size_t v0 = measure(top[k], 0);
    size_t v1 = measure(top[k], 1);
    printf("[cand%d] %p t=%zu recheck val0=%zu val1=%zu\n", k, (void *)top[k],
           top_t[k], v0, v1);
  }
  stop_waiters = 1;
  for (int i = 0; i < created; i++)
    fl(FUTEX_WAKE_PRIVATE, (unsigned int *)&inc[ID], 0x7fffffff);
  return 0;
}
