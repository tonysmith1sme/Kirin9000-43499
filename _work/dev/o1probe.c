// Probing for an order-1 allocation that is fully user-writable:
//   * io_uring_setup(): sqes array is __get_free_pages(get_order(entries*64))
//     and it is mmap()ed writable -> entries=128 gives exactly 8192 bytes (order 1)
//   * bpf(BPF_MAP_CREATE): bpf_map_area_alloc() uses kmalloc for <= 32 KiB
//   * mq_open / msg / socketpair 8 KiB: reference points
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static int io_uring_setup(unsigned e, struct io_uring_params *p)
{
    return (int)syscall(SYS_io_uring_setup, e, p);
}

int main(void)
{
    struct io_uring_params p;
    int fd, rc;

    memset(&p, 0, sizeof(p));
    fd = io_uring_setup(128, &p);
    printf("io_uring_setup(128) = %d errno=%d (%s)\n", fd,
           fd < 0 ? errno : 0, fd < 0 ? strerror(errno) : "ok");
    if (fd >= 0) {
        size_t sqes_sz = (size_t)p.sq_entries * 64;
        printf("  sq_entries=%u cq_entries=%u sqes=%zu bytes (order %d)\n",
               p.sq_entries, p.cq_entries, sqes_sz,
               sqes_sz > 4096 ? 1 : 0);
        void *sqes = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                          IORING_OFF_SQES);
        printf("  mmap(SQES, 8192) = %p errno=%d\n", sqes,
               sqes == MAP_FAILED ? errno : 0);
        if (sqes != MAP_FAILED) {
            memset(sqes, 0x5a, 8192);
            printf("  writable: first=%02x last=%02x\n",
                   ((unsigned char *)sqes)[0], ((unsigned char *)sqes)[8191]);
            munmap(sqes, 8192);
        }
        close(fd);
    }

    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = 4;
    attr.value_size = 8000;
    attr.max_entries = 1;
    rc = (int)syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    printf("bpf(BPF_MAP_CREATE, value=8000) = %d errno=%d (%s)\n", rc,
           rc < 0 ? errno : 0, rc < 0 ? strerror(errno) : "ok");
    if (rc >= 0)
        close(rc);

    return 0;
}
