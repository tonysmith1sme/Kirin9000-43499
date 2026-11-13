// Which setxattr size actually succeeds on this fs, and which order-1 cache does
// it fill?  We care about order-1 caches only (pagesperslab == 2), because only
// those call alloc_pages(order 1) and can therefore take the slab page that
// posix_timers_cache just released.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

static void show(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[512];
    printf("--- %s ---\n", tag);
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "xattr") || !strncmp(line, "kmalloc-256 ", 12) ||
            !strncmp(line, "kmalloc-512 ", 12) || !strncmp(line, "kmalloc-1k ", 11))
            printf("%s", line);
    }
    fclose(f);
    fflush(stdout);
}

int main(void)
{
    static char val[4096];
    const char *path = "/data/local/tmp/x8k";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);

    if (fd < 0) {
        printf("open: %d (%s)\n", errno, strerror(errno));
        return 1;
    }
    close(fd);
    memset(val, 0x41, sizeof(val));

    size_t sizes[] = { 32, 100, 180, 200, 400, 1000, 2000, 3000, 4000, 4096 };
    show("before");
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        char name[32];
        int rc;
        snprintf(name, sizeof(name), "user.v%u", (unsigned)sizes[i]);
        rc = setxattr(path, name, val, sizes[i], 0);
        printf("setxattr(%zu) = %d errno=%d (%s)\n", sizes[i], rc,
               rc ? errno : 0, rc ? strerror(errno) : "ok");
        if (rc == 0) {
            show("after");
            removexattr(path, name);
        }
    }

    /* now persist many of the largest accepted size */
    int ok = 0;
    size_t use = 0;
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        char name[32];
        snprintf(name, sizeof(name), "user.p%u", (unsigned)sizes[i]);
        if (setxattr(path, name, val, sizes[i], 0) == 0) {
            ok++;
            use = sizes[i];
        }
    }
    printf("persistent xattrs: %d (size %zu)\n", ok, use);
    show("persisted");
    return 0;
}
