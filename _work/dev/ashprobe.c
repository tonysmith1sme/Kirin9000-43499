/* Landing probe for the ashmem fops hijack.
 *
 * Before the hijack /dev/ashmem has a real file_operations with
 * .unlocked_ioctl = ashmem_ioctl, so ASHMEM_SET_NAME returns 0.
 * After the hijack the slot points at our (all-zero) payload page, so
 * .open is NULL (open still succeeds) and .unlocked_ioctl is NULL, which makes
 * vfs_ioctl() return -ENOTTY.  A change from 0 to -ENOTTY is the proof that the
 * pointer we planted is the one the kernel uses.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define ASHMEM_SET_NAME _IOW('a', 1, char[ASHMEM_NAME_LEN])
#define ASHMEM_GET_NAME _IOR('a', 2, char[ASHMEM_NAME_LEN])
#define ASHMEM_SET_SIZE _IOW('a', 3, size_t)
#define ASHMEM_GET_SIZE _IO('a', 4)
#define ASHMEM_NAME_LEN 256

int main(void)
{
    char name[ASHMEM_NAME_LEN];
    int fd;
    long r;
    int e;

    fd = open("/dev/ashmem", O_RDWR | O_CLOEXEC);
    printf("open /dev/ashmem -> %d (errno=%d %s)\n", fd, errno, strerror(errno));
    if (fd < 0)
        return 1;

    memset(name, 0, sizeof name);
    strcpy(name, "glkprobe");
    errno = 0;
    r = ioctl(fd, ASHMEM_SET_NAME, name);
    e = errno;
    printf("ioctl SET_NAME  -> %ld (errno=%d %s)\n", r, e, strerror(e));

    errno = 0;
    r = ioctl(fd, ASHMEM_GET_SIZE, 0);
    e = errno;
    printf("ioctl GET_SIZE  -> %ld (errno=%d %s)\n", r, e, strerror(e));

    close(fd);
    return 0;
}
