#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define ASHMEM_NAME_LEN 256
#define __ASHMEMIOC 0x77
#define ASHMEM_SET_NAME _IOW(__ASHMEMIOC, 1, char[ASHMEM_NAME_LEN])
#define ASHMEM_GET_NAME _IOR(__ASHMEMIOC, 2, char[ASHMEM_NAME_LEN])
#define ASHMEM_SET_SIZE _IOW(__ASHMEMIOC, 3, size_t)

static void rd(const char *p, char *b, size_t n) {
  b[0] = 0;
  int fd = open(p, O_RDONLY | O_CLOEXEC);
  if (fd < 0) { snprintf(b, n, "open-fail errno=%d", errno); return; }
  ssize_t r = read(fd, b, n - 1);
  close(fd);
  if (r <= 0) { snprintf(b, n, "read-fail errno=%d", errno); return; }
  b[r] = 0;
  b[strcspn(b, "\r\n")] = 0;
}

int main(void) {
  printf("uid=%d euid=%d pid=%d\n", getuid(), geteuid(), getpid());

  char bootid[128];
  rd("/proc/sys/kernel/random/boot_id", bootid, sizeof(bootid));
  printf("[boot_id] %s\n", bootid);

  char attr[128], enforce[32], status[2048];
  rd("/proc/self/attr/current", attr, sizeof(attr));
  rd("/sys/fs/selinux/enforce", enforce, sizeof(enforce));
  rd("/proc/self/status", status, sizeof(status));
  printf("[context] attr=%s enforce=%s\n", attr, enforce);
  char *p = strstr(status, "Seccomp:");
  printf("[status] %s", p ? p : "no Seccomp line\n");

  const char *paths[] = {"/dev/ashmem", NULL, NULL};
  static char perboot[256];
  snprintf(perboot, sizeof(perboot), "/dev/ashmem%s", bootid);
  paths[1] = perboot;

  for (int i = 0; i < 2; i++) {
    int fd = open(paths[i], O_RDWR | O_CLOEXEC);
    printf("[ashmem] open %s -> %d errno=%d\n", paths[i], fd, errno);
    if (fd < 0)
      continue;
    size_t sz = 0x1000;
    int r = ioctl(fd, ASHMEM_SET_SIZE, sz);
    printf("[ashmem] SET_SIZE -> %d errno=%d\n", r, errno);
    char nm[ASHMEM_NAME_LEN];
    memset(nm, 0x41, sizeof(nm));
    memcpy(nm, "TESTBLOB-0123456789", 19);
    r = ioctl(fd, ASHMEM_SET_NAME, nm);
    printf("[ashmem] SET_NAME -> %d errno=%d\n", r, errno);
    char out[ASHMEM_NAME_LEN];
    memset(out, 0, sizeof(out));
    r = ioctl(fd, ASHMEM_GET_NAME, out);
    printf("[ashmem] GET_NAME -> %d errno=%d name=%s\n", r, errno, out);
    void *m = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    printf("[ashmem] mmap -> %p errno=%d\n", m, errno);
    close(fd);
  }

  int *f = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  *f = 0;
  long lr = syscall(SYS_futex, f, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
  printf("[futex] LOCK_PI -> %ld errno=%d\n", lr, errno);
  lr = syscall(SYS_futex, f, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
  printf("[futex] UNLOCK_PI -> %ld errno=%d\n", lr, errno);

  struct { unsigned int size, policy; unsigned long long flags; int nice;
           unsigned int prio; unsigned long long rt, dl, per; } sa;
  memset(&sa, 0, sizeof(sa));
  sa.size = sizeof(sa);
  sa.policy = 3; /* SCHED_BATCH */
  sa.nice = 5;
  long sr = syscall(SYS_sched_setattr, 0, &sa, 0);
  printf("[sched_setattr] self -> %ld errno=%d\n", sr, errno);

  int pf[2];
  int pr = pipe(pf);
  int fr = pr == 0 ? fcntl(pf[0], F_SETPIPE_SZ, 32 * 4096) : -1;
  printf("[pipe] pipe=%d F_SETPIPE_SZ(128K)=%d errno=%d\n", pr, fr, errno);

  printf("[cpu] ncpu=%ld\n", sysconf(_SC_NPROCESSORS_ONLN));
  return 0;
}
