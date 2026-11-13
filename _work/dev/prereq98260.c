/* Verify the CVE-2026-98260 prerequisites on this device, one by one. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int clone_fn(void *arg) {
    (void) arg;
    return 0;
}

static void *pth_fn(void *arg) {
    (void) arg;
    printf("    thread tid=%ld leader=%ld\n", (long) syscall(SYS_gettid),
           (long) getpid());
    return NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    /* 1) per-thread CPU timer */
    timer_t t = (timer_t) 0;
    struct sigevent sev;
    memset(&sev, 0, sizeof(sev));
    sev.sigev_notify = SIGEV_NONE;
    errno = 0;
    int r = timer_create(CLOCK_THREAD_CPUTIME_ID, &sev, &t);
    printf("[1] timer_create(CLOCK_THREAD_CPUTIME_ID) = %d errno=%d (%s)\n",
           r, r ? errno : 0, r ? strerror(errno) : "ok");
    if (r == 0) {
        struct itimerspec its;
        memset(&its, 0, sizeof(its));
        its.it_value.tv_sec = 3600;
        errno = 0;
        int r2 = timer_settime(t, 0, &its, NULL);
        printf("    timer_settime = %d errno=%d (%s)\n", r2, r2 ? errno : 0,
               r2 ? strerror(errno) : "ok");
    }

    /* 2) clone(CLONE_VM) without CLONE_SIGHAND/CLONE_THREAD */
    void *stack = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    errno = 0;
    pid_t c = clone(clone_fn, (char *) stack + (1 << 20), CLONE_VM | SIGCHLD, NULL);
    printf("[2] clone(CLONE_VM|SIGCHLD) = %d errno=%d (%s)\n", (int) c,
           c < 0 ? errno : 0, c < 0 ? strerror(errno) : "ok");
    if (c > 0) { int st = 0; waitpid(c, &st, 0); }

    /* 3) non-leader execve */
    pid_t p = fork();
    if (p == 0) {
        pthread_t th;
        pthread_create(&th, NULL, pth_fn, NULL);
        pthread_join(th, NULL);              /* th exits; main is leader again */
        pthread_create(&th, NULL, pth_fn, NULL);
        usleep(1000);
        char *argv[] = {"/system/bin/true", NULL};
        execve(argv[0], argv, NULL);         /* main thread, exec after a thread ran */
        _exit(0);
    }
    int st = 0;
    waitpid(p, &st, 0);
    printf("[3] exec after thread activity: status=%d\n", st);

    /* 4) mmap hammer */
    int ok = 0;
    for (int i = 0; i < 1000; i++) {
        void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m != MAP_FAILED) {
            mprotect(m, 4096, PROT_READ);
            munmap(m, 4096);
            ok++;
        }
    }
    printf("[4] mmap/mprotect/munmap cycles = %d\n", ok);
    printf("[5] uid=%d\n", getuid());
    return 0;
}
