/* Try every "read kernel log without root" channel. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_syslog
#define SYS_syslog 116
#endif
#define SYSLOG_ACTION_READ_ALL 3
#define SYSLOG_ACTION_SIZE_BUFFER 10

static const char *paths[] = {
    "/proc/kmsg", "/dev/kmsg",
    "/sys/fs/pstore/console-ramoops-0", "/sys/fs/pstore/console-ramoops",
    "/proc/last_kmsg", "/dev/hwlog_exception", "/dev/hwlog_dubai",
};

int main(void)
{
    char buf[8192];
    long r;
    int fd;
    size_t i;

    errno = 0;
    fd = open("/proc/sys/kernel/dmesg_restrict", O_RDONLY);
    if (fd >= 0) {
        int n = (int) read(fd, buf, sizeof buf - 1);
        if (n > 0) {
            buf[n] = 0;
            printf("dmesg_restrict = %s", buf);
        }
        close(fd);
    } else {
        printf("dmesg_restrict: open errno=%d %s\n", errno, strerror(errno));
    }

    errno = 0;
    r = syscall(SYS_syslog, SYSLOG_ACTION_SIZE_BUFFER, NULL, 0);
    printf("syslog(SIZE_BUFFER) -> %ld errno=%d %s\n", r, errno, strerror(errno));

    errno = 0;
    r = syscall(SYS_syslog, SYSLOG_ACTION_READ_ALL, buf, (int) sizeof buf);
    printf("syslog(READ_ALL)    -> %ld errno=%d %s\n", r, errno, strerror(errno));
    if (r > 0) {
        long start = r > 400 ? r - 400 : 0;
        buf[r < (long) sizeof buf ? r : (long) sizeof buf - 1] = 0;
        printf("---- tail ----\n%s\n", buf + start);
    }

    for (i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        errno = 0;
        int f = open(paths[i], O_RDONLY | O_NONBLOCK);
        printf("%-38s -> %d errno=%d %s\n", paths[i], f, errno, strerror(errno));
        if (f >= 0) close(f);
    }
    return 0;
}
