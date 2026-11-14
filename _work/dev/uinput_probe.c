/* Behavioural probe for the uinput fops hijack.
 *
 * ui_set_evbit() goes through file->f_op->unlocked_ioctl.  Before the hijack
 * uinput's own handler answers (0 on success); after planting a pointer to our
 * all-zero payload page the handler pointer is NULL, so vfs_ioctl() returns
 * -ENOTTY.  0 -> -ENOTTY on the same call is the landing proof.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define UINPUT_IOCTL_BASE 'U'
#define UI_SET_EVBIT _IOW(UINPUT_IOCTL_BASE, 100, int)
#define EV_KEY 0x01

int main(void)
{
    int fd, r;
    char b[8] = { 0 };

    errno = 0;
    fd = open("/dev/uinput", O_RDWR | O_CLOEXEC);
    printf("open  -> %d errno=%d %s\n", fd, errno, strerror(errno));
    if (fd < 0)
        return 1;

    errno = 0;
    r = ioctl(fd, UI_SET_EVBIT, EV_KEY);
    printf("ioctl UI_SET_EVBIT -> %d errno=%d %s\n", r, errno, strerror(errno));

    errno = 0;
    r = (int) write(fd, b, sizeof b);
    printf("write(8)           -> %d errno=%d %s\n", r, errno, strerror(errno));

    close(fd);
    return 0;
}
