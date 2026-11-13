// Probe: are SysV message queues usable for uid 2000 here, and does a ~200 byte
// message land in kmalloc-256 (the cache that is genuinely order-1: 32*256=8192)?
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <unistd.h>

struct msgbuf_ { long mtype; char mtext[256]; };

static void show(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[512];
    printf("--- %s ---\n", tag);
    if (!f) return;
    while (fgets(line, sizeof(line), f))
        if (!strncmp(line, "kmalloc-256 ", 12))
            printf("%s", line);
    fclose(f);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    int nq = argc > 1 ? atoi(argv[1]) : 16;
    int per = argc > 2 ? atoi(argv[2]) : 60;
    struct msgbuf_ m;
    int qs[64], n = 0, sent = 0;

    m.mtype = 1;
    memset(m.mtext, 0x41, sizeof(m.mtext));
    show("before");
    for (int i = 0; i < nq && n < 64; i++) {
        int q = msgget(IPC_PRIVATE, 0600 | IPC_CREAT);
        if (q < 0) {
            printf("msgget[%d]: %d (%s)\n", i, errno, strerror(errno));
            break;
        }
        qs[n++] = q;
        for (int k = 0; k < per; k++) {
            /* 0x30 (msg_msg) + 200 = 272 -> kmalloc-512; use 190 for kmalloc-256 */
            if (msgsnd(q, &m, 190, IPC_NOWAIT) != 0) {
                printf("msgsnd[%d][%d]: %d (%s)\n", i, k, errno,
                       strerror(errno));
                break;
            }
            sent++;
        }
    }
    printf("queues=%d messages=%d\n", n, sent);
    show("after");
    sleep(1);
    show("after1s");
    for (int i = 0; i < n; i++)
        msgctl(qs[i], IPC_RMID, NULL);
    show("freed");
    return 0;
}
