/* Can we allocate a >=order-4 UNMOVABLE block from uid 2000?  That is what
 * makes the page allocator *steal* a whole pageblock (can_steal_fallback() is
 * true for order >= pageblock_order/2) and relabel it MIGRATE_UNMOVABLE --
 * which is what decides whether a discarded slab page comes back on the
 * UNMOVABLE free lists where a slab allocation can find it.
 *
 * Usage: xa <size> [n]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    int size = argc > 1 ? atoi(argv[1]) : 65536;
    int n = argc > 2 ? atoi(argv[2]) : 1;
    unsigned char *v = malloc(size);
    char path[128];
    int i, ok = 0, e = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(v, 0x41, size);
    for (i = 0; i < n; i++) {
        int fd;
        snprintf(path, sizeof path, "/data/local/tmp/.xa_pg%d", i);
        fd = open(path, O_CREAT | O_RDWR, 0600);
        if (fd < 0) {
            e = errno;
            break;
        }
        if (fsetxattr(fd, "user.pg", v, size, 0) != 0) {
            e = errno;
            close(fd);
            unlink(path);
            break;
        }
        close(fd);
        ok++;
    }
    printf("size=%d ok=%d last_errno=%d (%s)\n", size, ok, e,
           e ? strerror(e) : "-");
    for (i = 0; i < ok; i++) {
        snprintf(path, sizeof path, "/data/local/tmp/.xa_pg%d", i);
        unlink(path);
    }
    return 0;
}
