#define _GNU_SOURCE
#define __ARM 1
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <unistd.h>

#include "kernelsnitch/timeutils.h"

#define ID 128
#define APPENDED 4096
#define INC_SZ 4096

static volatile unsigned char *inc_futex;

static long fl(long op, unsigned int *a, unsigned int v, void *t, unsigned int *a2, unsigned int v3) {
  return syscall(SYS_futex, a, op, v, t, a2, v3);
}

static void *waiter(void *arg) {
  (void)arg;
  *(volatile int *)&inc_futex[0] = 0;
  fl(FUTEX_WAIT_PRIVATE, (unsigned int *)&inc_futex[ID], 0, NULL, NULL, 0);
  return NULL;
}

static size_t measure(size_t addr) {
  size_t t[128];
  for (int i = 0; i < 128; i++) {
    sched_yield();
    size_t a = rdtsc_begin();
    fl(FUTEX_WAKE_PRIVATE, (unsigned int *)addr, 0, NULL, NULL, 0);
    size_t b = rdtsc_end();
    t[i] = b - a;
  }
  for (int i = 0; i < 128; i++)
    for (int j = i + 1; j < 128; j++)
      if (t[j] < t[i]) { size_t s = t[i]; t[i] = t[j]; t[j] = s; }
  size_t s = 0;
  for (int i = 0; i < 8; i++) s += t[i];
  return s / 8;
}

int main(void) {
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(0, &set);
  sched_setaffinity(0, sizeof(set), &set);

  size_t page = sysconf(_SC_PAGESIZE);
  inc_futex = mmap(0, INC_SZ, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  size_t region = 4UL << 20;
  unsigned char *futs = mmap(0, region, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (inc_futex == MAP_FAILED || futs == MAP_FAILED) { perror("mmap"); return 1; }

  size_t approx = measure((size_t)&futs[0]);
  size_t approx2 = measure((size_t)&futs[page + 8]);
  size_t base = approx < approx2 ? approx : approx2;
  printf("[diag] page=%zu approx=%zu/%zu ticks\n", page, approx, approx2);

  /* pile 4096 waiters onto the bucket of &inc_futex[128] */
  pthread_t th[APPENDED];
  int created = 0;
  for (int i = 0; i < APPENDED; i++) {
    if (pthread_create(&th[i], NULL, waiter, NULL) != 0) break;
    created++;
  }
  usleep(300000);
  size_t piled = measure((size_t)&inc_futex[ID]);
  printf("[diag] appended=%d piled_bucket=%zu ticks (ratio %.1f) threshold10x=%zu\n",
         created, piled, (double)piled / (double)base, base * 10);

  /* scan 4MB / 8B = 512K addresses, keep the slowest */
  size_t n = region / 8;
  size_t *times = calloc(n, sizeof(size_t));
  size_t hits = 0, slow_thresh = base * 10;
  size_t best[8] = {0}, best_t[8] = {0};
  for (size_t i = 1; i < n; i++) {
    size_t a = (size_t)&futs[i * 8];
    size_t t = measure(a);
    times[i] = t;
    if (t > slow_thresh) hits++;
    for (int k = 0; k < 8; k++) {
      if (t > best_t[k]) {
        for (int m = 7; m > k; m--) { best[m] = best[m - 1]; best_t[m] = best_t[m - 1]; }
        best[k] = a; best_t[k] = t;
        break;
      }
    }
  }
  printf("[diag] scanned=%zu hits(>10x)=%zu\n", n - 1, hits);
  for (int k = 0; k < 8; k++) {
    if (!best[k]) continue;
    /* stability check: 40 repeats */
    int slow = 0;
    size_t med = 0;
    size_t s[40];
    for (int r = 0; r < 40; r++) s[r] = measure(best[k]);
    for (int r = 0; r < 40; r++) if (s[r] > slow_thresh) slow++;
    med = s[20];
    printf("[diag] cand[%d] %p first=%zu med=%zu slow=%d/40\n", k,
           (void *)best[k], best_t[k], med, slow);
  }
  return 0;
}
