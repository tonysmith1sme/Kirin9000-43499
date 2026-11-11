#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int f_lock = 0;     /* FUTEX_LOCK_PI target held by main   */
static int f_target = 0;   /* pi target for requeue_pi           */
static int f_wait = 0;     /* FUTEX_WAIT_REQUEUE_PI address      */
static volatile int tid_lockpi, tid_requeue, go_lockpi, go_requeue;

struct sched_attr {
  unsigned int size, sched_policy;
  unsigned long long sched_flags;
  int sched_nice;
  unsigned int sched_priority;
  unsigned long long sched_runtime, sched_deadline, sched_period;
  unsigned int util_min, util_max;
};

static void sattr(int tid, int policy, int nice, int prio, const char *what) {
  struct sched_attr sa;
  memset(&sa, 0, sizeof(sa));
  sa.size = sizeof(sa);
  sa.sched_policy = policy;
  sa.sched_nice = nice;
  sa.sched_priority = prio;
  errno = 0;
  long r = syscall(SYS_sched_setattr, tid, &sa, 0);
  printf("[%s] policy=%d nice=%d prio=%d tid=%d -> ret=%ld errno=%d\n",
         what, policy, nice, prio, tid, r, errno);
}

static void *lockpi_thread(void *a) {
  (void)a;
  tid_lockpi = (int)syscall(SYS_gettid);
  go_lockpi = 1;
  syscall(SYS_futex, &f_lock, FUTEX_LOCK_PI, 0, 0, 0, 0);
  return 0;
}

static void *requeue_thread(void *a) {
  (void)a;
  tid_requeue = (int)syscall(SYS_gettid);
  go_requeue = 1;
  syscall(SYS_futex, &f_wait, FUTEX_WAIT_REQUEUE_PI, 0, 0, &f_target, 0);
  return 0;
}

static void state(const char *tag, int tid) {
  char p[64], buf[256];
  snprintf(p, sizeof(p), "/proc/%d/stat", tid);
  FILE *f = fopen(p, "r");
  if (!f) { printf("  %s: no stat\n", tag); return; }
  if (fgets(buf, sizeof(buf), f)) {
    char *rp = strrchr(buf, ')');
    printf("  %s tid=%d state=%c\n", tag, tid, rp ? rp[2] : '?');
  }
  fclose(f);
}

int main(void) {
  pthread_t t1, t2;

  /* 1) waiter blocked inside FUTEX_LOCK_PI (rt_mutex wait) */
  syscall(SYS_futex, &f_lock, FUTEX_LOCK_PI, 0, 0, 0, 0);   /* main owns */
  pthread_create(&t1, 0, lockpi_thread, 0);
  while (!go_lockpi) usleep(1000);
  usleep(200000);
  state("lock_pi_waiter", tid_lockpi);
  sattr(tid_lockpi, 3, 1, 0, "pi-wait batch nice=1");
  sattr(tid_lockpi, 0, 5, 0, "pi-wait normal nice=5");
  sattr(tid_lockpi, 0, -5, 0, "pi-wait normal nice=-5");
  sattr(tid_lockpi, 3, 19, 0, "pi-wait batch nice=19");

  /* 2) thread blocked in FUTEX_WAIT_REQUEUE_PI (the exploit's state) */
  syscall(SYS_futex, &f_target, FUTEX_LOCK_PI, 0, 0, 0, 0); /* main owns target */
  pthread_create(&t2, 0, requeue_thread, 0);
  while (!go_requeue) usleep(1000);
  usleep(200000);
  state("requeue_waiter", tid_requeue);
  sattr(tid_requeue, 3, 1, 0, "requeue-wait batch nice=1");
  sattr(tid_requeue, 0, 5, 0, "requeue-wait normal nice=5");
  sattr(tid_requeue, 0, -5, 0, "requeue-wait normal nice=-5");
  sattr(tid_requeue, 0, 0, 0, "requeue-wait noop");

  /* 3) control: normal sleeping thread */
  state("self", (int)syscall(SYS_gettid));
  printf("done\n");
  return 0;
}
