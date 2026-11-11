/* Make stdout durable: after every fflush(stdout) also fsync(1).
 * The app flushes each log line, so this turns a kernel panic into a
 * recoverable trace instead of a zeroed page-cache page. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>

static int (*real_fflush)(FILE *) = 0;
static int (*real_fclose)(FILE *) = 0;

int fflush(FILE *f) {
    if (!real_fflush) real_fflush = (int (*)(FILE *)) dlsym(RTLD_NEXT, "fflush");
    int r = real_fflush(f);
    if (f == stdout || f == stderr) {
        (void) fsync(f == stdout ? 1 : 2);
    }
    return r;
}

int fclose(FILE *f) {
    if (!real_fclose) real_fclose = (int (*)(FILE *)) dlsym(RTLD_NEXT, "fclose");
    int r = real_fclose(f);
    (void) fsync(1);
    return r;
}
