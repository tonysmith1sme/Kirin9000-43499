#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    const char *paths[] = { "/dev/ashmem", "/dev/uinput", "/dev/uhid", "/dev/tun",
                            "/dev/hwgnss", "/dev/hwlog_dubai", "/dev/hwlog_junk" };
    int n = (int) (sizeof paths / sizeof paths[0]);

    if (argc > 1) {
        int fd = open(argv[1], O_RDWR | O_CLOEXEC);
        printf("%-24s O_RDWR -> %d errno=%d %s\n", argv[1], fd, errno, strerror(errno));
        if (fd >= 0) close(fd);
        return 0;
    }
    for (int i = 0; i < n; i++) {
        errno = 0;
        int fd = open(paths[i], O_RDWR | O_CLOEXEC);
        printf("%-24s O_RDWR -> %d errno=%d %s\n", paths[i], fd, errno, strerror(errno));
        if (fd >= 0) close(fd);
        errno = 0;
        int wfd = open(paths[i], O_WRONLY | O_CLOEXEC);
        printf("%-24s O_WRONLY -> %d errno=%d %s\n", paths[i], wfd, errno, strerror(errno));
        if (wfd >= 0) close(wfd);
    }
    return 0;
}
