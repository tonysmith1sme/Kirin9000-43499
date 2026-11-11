#define _GNU_SOURCE
#define __ARM 1
#include <errno.h>
#include <pthread.h>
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

static long fl(long op, unsigned int *a, unsigned int v) {
  return syscall(SYS_futex, a, op, v, NULL, NULL, 0);
}

static void *waiter(void *arg) {
  (void)arg;
  fl(FUTEX_WAIT_PRIVATE, (unsigned int *)&inc_futex[ID], 0);
  return NULL;
}

static size_t measure(size_t addr) {
  size_t t[64];
  for (int i = 0; i < 64; i++) {
    sched_yield();
    size_t a = rdtsc_begin();
    fl(FUTEX_WAKE_PRIVATE, (unsigned int *)addr, 0);
    size_t b = rdtsc_end();
    t[i] = b - a;
  }
  for (int i = 0; i < 64; i++)
    for (int j = i + 1; j < 64; j++)
      if (t[j] < t[i]) { size_t s = t[i]; t[i] = t[j]; t[j] = s; }
  return (t[0] + t[1] + t[2] + t[3]) / 4;
}

int main(void) {
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(0, &set);
  sched_setaffinity(0, sizeof(set), &set);

  /* counter resolution: /proc/self/stat, getpid loop */
  size_t a0 = rdtsc_begin();
  for (int i = 0; i < 1000; i++) syscall(SYS_getpid);
  size_t a1 = rdtsc_end();
  size_t b0 = rdtsc_begin();
  usleep(10000);
  size_t b1 = rdtsc_end();
  printf("[clk] 1000 getpid = %zu ticks ; usleep(10ms) = %zu ticks\n",
         a1 - a0, b1 - b0);

  size_t page = sysconf(_SC_PAGESIZE);
  inc_futex = mmap(0, INC_SZ, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  size_t region = 4UL << 20;
  unsigned char *futs = mmap(0, region, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);

  size_t empty1 = measure((size_t)&futs[0]);
  size_t empty2 = measure((size_t)&futs[page + 8]);
  printf("[base] empty buckets: %zu %zu ticks\n", empty1, empty2);

  pthread_t th[APPENDED];
  int created = 0;
  for (int i = 0; i < APPENDED; i++)
    if (pthread_create(&th[i], NULL, waiter, NULL) == 0) created++;
  usleep(300000);
  size_t piled[5];
  for (int i = 0; i < 5; i++) piled[i] = measure((size_t)&inc_futex[ID]);
  printf("[piled] appended=%d times=%zu %zu %zu %zu %zu\n", created,
         piled[0], piled[1], piled[2], piled[3], piled[4]);

  size_t n = region / 8;
  size_t hist[7] = {0};
  size_t top_addr[5] = {0}, top_t[5] = {0};
  for (size_t i = 1; i < n; i++) {
    size_t addr = (size_t)&futs[i * 8];
    size_t t = measure(addr);
    if (t == 0) hist[0]++;
    else if (t <= 5) hist[1]++;
    else if (t <= 20) hist[2]++;
    else if (t <= 100) hist[3]++;
    else if (t <= 500) hist[4]++;
    else if (t <= 1500) hist[5]++;
    else hist[6]++;
    for (int k = 0; k < 5; k++) {
      if (t > top_t[k]) {
        for (int m = 4; m > k; m--) { top_addr[m] = top_addr[m - 1]; top_t[m] = top_t[m - 1]; }
        top_addr[k] = addr; top_t[k] = t;
        break;
      }
    }
  }
  printf("[hist] 0=%zu 1-5=%zu 6-20=%zu 21-100=%zu 101-500=%zu 501-1500=%zu >1500=%zu (n=%zu)\n",
         hist[0], hist[1], hist[2], hist[3], hist[4], hist[5], hist[6], n - 1);
  for (int k = 0; k < 5; k++) {
    size_t s[10];
    for (int r = 0; r < 10; r++) s[r] = measure(top_addr[k]);
    printf("[top%d] %p t=%zu repeats=%zu %zu %zu %zu %zu\n", k,
           (void *)top_addr[k], top_t[k], s[0], s[1], s[2], s[3], s[4]);
  }
  return 0;
}
