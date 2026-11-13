// Collect a corpus of *real* kernel PCs (regs->pc is not PAC-signed) so the
// KASLR slide can be solved offline against kallsyms.
//   usage: perfips [n]        (default 30000 syscall rounds)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MAXH 512

static uint64_t keys[MAXH];
static int cnt[MAXH];
static int nh;

static void add(uint64_t v)
{
    for (int i = 0; i < nh; i++)
        if (keys[i] == v) {
            cnt[i]++;
            return;
        }
    if (nh < MAXH) {
        keys[nh] = v;
        cnt[nh] = 1;
        nh++;
    }
}

int main(int argc, char **argv)
{
    int rounds = argc > 1 ? atoi(argv[1]) : 30000;
    struct perf_event_attr a;
    memset(&a, 0, sizeof(a));
    a.type = PERF_TYPE_SOFTWARE;
    a.size = sizeof(a);
    a.config = PERF_COUNT_SW_CPU_CLOCK;
    a.sample_type = PERF_SAMPLE_IP;
    a.sample_period = 1;
    a.disabled = 1;
    a.exclude_user = 1;   /* kernel context only */
    a.exclude_hv = 1;
    a.wakeup_events = 1;

    int fd = (int)syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
    if (fd < 0) {
        printf("perf_event_open: %d %s\n", errno, strerror(errno));
        return 1;
    }
    size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
    int np = 16;
    struct perf_event_mmap_page *meta =
        mmap(NULL, pgsz * (size_t)(1 + np), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (meta == MAP_FAILED) {
        printf("mmap: %d\n", errno);
        return 1;
    }
    uint8_t *data = (uint8_t *)meta + pgsz;
    size_t dsz = pgsz * (size_t)np;

    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    for (int i = 0; i < rounds; i++) {
        char b[64];
        int f = open("/proc/self/stat", O_RDONLY);
        if (f >= 0) {
            (void)!read(f, b, sizeof(b));
            close(f);
        }
        (void)!getpid();
    }
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);

    uint64_t head = meta->data_head;
    __sync_synchronize();
    size_t off = (size_t)meta->data_tail % dsz;
    size_t avail = (size_t)head - (size_t)meta->data_tail;
    if (avail > dsz) avail = dsz;
    int nrec = 0;
    while (avail >= 16) {
        struct perf_event_header h;
        memcpy(&h, data + off, sizeof(h));
        if (h.size < sizeof(h) || h.size > avail) break;
        if (h.type == PERF_RECORD_SAMPLE && h.size >= 16) {
            uint64_t ip;
            memcpy(&ip, data + ((off + sizeof(h)) % dsz), 8);
            add(ip);
            nrec++;
        }
        off = (off + h.size) % dsz;
        avail -= h.size;
    }
    printf("# samples=%d unique=%d\n", nrec, nh);
    /* insertion sort by count desc */
    for (int i = 1; i < nh; i++) {
        uint64_t k = keys[i];
        int c = cnt[i], j = i - 1;
        while (j >= 0 && cnt[j] < c) {
            keys[j + 1] = keys[j];
            cnt[j + 1] = cnt[j];
            j--;
        }
        keys[j + 1] = k;
        cnt[j + 1] = c;
    }
    for (int i = 0; i < nh; i++)
        printf("IP %016llx %d\n", (unsigned long long)keys[i], cnt[i]);
    return 0;
}
