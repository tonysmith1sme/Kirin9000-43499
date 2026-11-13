/*
 * 64560 泄漏路径最小验证：
 *   leader(pause) 自己 sys_exit -> __exit_signal: leader->sighand = NULL
 *   A 在 clock_nanosleep(PROCESS_CPUTIME_ID, 1s) 里睡着
 *   pinger 每 10ms 打断 A -> A 走 disarm: posix_cpu_timer_set(zero)
 *     -> lock_task_sighand(leader) == NULL -> -ESRCH -> 跳过 del -> **泄漏**
 * 只要 A 在 leader 死的时候是睡着的（几乎总是），泄漏就必然发生。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile int g_stop, g_atid, g_leader_dead;
static volatile int g_esrch, g_intr, g_other;
static volatile long g_last;

static void usr1(int s) { (void)s; }

static void *sleeper(void *a)
{
    struct timespec ts = { 1, 0 };   /* 1 秒 CPU：永远等不到，只能被打断 */
    (void)a;
    g_atid = (int)syscall(SYS_gettid);
    while (!g_stop) {
        long r = syscall(SYS_clock_nanosleep, 2, 0, &ts, NULL);
        g_last = r < 0 ? -(long)errno : r;
        if (r < 0) {
            if (errno == ESRCH)
                __sync_fetch_and_add(&g_esrch, 1);
            else if (errno == EINTR)
                __sync_fetch_and_add(&g_intr, 1);
            else
                __sync_fetch_and_add(&g_other, 1);
        }
    }
    return NULL;
}

static void *pinger(void *a)
{
    (void)a;
    while (!g_stop && !g_atid)
        usleep(100);
    while (!g_stop) {
        syscall(SYS_tgkill, getpid(), g_atid, SIGUSR1);
        if (g_leader_dead) {
            struct timespec t0, t1;
            int ms = 0;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            while (g_esrch == 0 && ms < 300) {
                usleep(1000);
                clock_gettime(CLOCK_MONOTONIC, &t1);
                ms = (int)((t1.tv_sec - t0.tv_sec) * 1000 +
                           (t1.tv_nsec - t0.tv_nsec) / 1000000);
            }
            printf("RESULT esrch=%d intr=%d other=%d last=%ld after=%dms\n",
                   g_esrch, g_intr, g_other, g_last, ms);
            _exit(0);
        }
        usleep(10000);          /* 10ms：窗口 = 一整段睡眠 */
    }
    return NULL;
}

int main(void)
{
    pthread_t th, pt;
    struct sigaction sa;
    struct timespec t0, t1;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = usr1;
    sigaction(SIGUSR1, &sa, NULL);

    pthread_create(&pt, NULL, pinger, NULL);
    pthread_create(&th, NULL, sleeper, NULL);
    usleep(150000);             /* 让 A arm + 被打断几次（正常路径） */

    printf("before leader exit: esrch=%d intr=%d other=%d last=%ld\n",
           g_esrch, g_intr, g_other, g_last);

    /* leader 线程自己线程退出：不带走其他线程，但会 NULL 掉自己的 sighand */
    g_leader_dead = 1;
    syscall(SYS_exit, 0);
    return 0;   /* 不会到这 */
}
