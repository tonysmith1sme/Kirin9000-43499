#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int target_tid;

struct sched_attr {
  unsigned int size, sched_policy;
  unsigned long long sched_flags;
  int sched_nice;
  unsigned int sched_priority;
  unsigned long long sched_runtime, sched_deadline, sched_period;
  unsigned int util_min, util_max;
};

static void *sleeper(void *a) {
  (void)a;
  target_tid = (int)syscall(SYS_gettid);
  int *f = (int *)a;
  syscall(SYS_futex, f, FUTEX_WAIT, 0, 0, 0, 0);
  return 0;
}

static void try(int policy, int nice, const char *what) {
  struct sched_attr sa;
  memset(&sa, 0, sizeof(sa));
  sa.size = sizeof(sa);
  sa.sched_policy = policy;
  sa.sched_nice = nice;
  errno = 0;
  long r = syscall(SYS_sched_setattr, target_tid, &sa, 0);
  printf("[sched_setattr] %-28s tid=%d ret=%ld errno=%d\n", what, target_tid, r, errno);
}

int main(void) {
  static int f = 0;
  pthread_t t;
  pthread_create(&t, 0, sleeper, &f);
  usleep(200000);
  printf("self tid=%d target tid=%d\n", (int)syscall(SYS_gettid), target_tid);

  struct sched_attr sa;
  memset(&sa, 0, sizeof(sa));
  sa.size = sizeof(sa);
  sa.sched_policy = 3; /* SCHED_BATCH */
  sa.sched_nice = 1;
  errno = 0;
  long r = syscall(SYS_sched_setattr, 0, &sa, 0);
  printf("[self] batch nice=1 ret=%ld errno=%d\n", r, errno);

  try(0, 5, "OTHER SCHED_NORMAL nice=5");
  try(3, 5, "OTHER SCHED_BATCH nice=5");
  try(5, 0, "OTHER SCHED_IDLE");
  try(3, 19, "OTHER SCHED_BATCH nice=19");
  try(0, -5, "OTHER SCHED_NORMAL nice=-5");
  try(3, 5, "OTHER SCHED_BATCH again");

  /* the exploit's exact shape: size = 48 (VER0) */
  struct sched_attr sa2;
  memset(&sa2, 0, sizeof(sa2));
  sa2.size = 48;
  sa2.sched_policy = 3;
  sa2.sched_nice = 7;
  errno = 0;
  r = syscall(SYS_sched_setattr, target_tid, &sa2, 0);
  printf("[ver0-48] ret=%ld errno=%d\n", r, errno);
  return 0;
}
