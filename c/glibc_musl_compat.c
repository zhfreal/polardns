#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <sys/select.h>

int __fprintf_chk(FILE *fp, int flag, const char *format, ...) {
    (void)flag;
    va_list ap;
    va_start(ap, format);
    int ret = vfprintf(fp, format, ap);
    va_end(ap);
    return ret;
}

int __vfprintf_chk(FILE *fp, int flag, const char *format, va_list ap) {
    (void)flag;
    return vfprintf(fp, format, ap);
}

int __snprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, ...) {
    (void)flag;
    if (maxlen > slen) {
        abort();
    }
    va_list ap;
    va_start(ap, format);
    int ret = vsnprintf(s, maxlen, format, ap);
    va_end(ap);
    return ret;
}

int __vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, va_list ap) {
    (void)flag;
    if (maxlen > slen) {
        abort();
    }
    return vsnprintf(s, maxlen, format, ap);
}

void __explicit_bzero_chk(void *dst, size_t len, size_t dstlen) {
    if (len > dstlen) {
        abort();
    }
    volatile unsigned char *p = (volatile unsigned char *)dst;
    while (len--) {
        *p++ = 0;
    }
}

size_t __fread_chk(void *ptr, size_t ptrlen, size_t size, size_t n, FILE *stream) {
    if (size != 0 && n > ptrlen / size) {
        abort();
    }
    return fread(ptr, size, n, stream);
}

ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen) {
    if (nbytes > buflen) {
        abort();
    }
    return read(fd, buf, nbytes);
}

long __fdelt_chk(long d) {
    if (d < 0 || d >= (long)FD_SETSIZE) {
        abort();
    }
    return d / (long)(8 * sizeof(long));
}

long __isoc23_strtol(const char *nptr, char **endptr, int base) {
    return strtol(nptr, endptr, base);
}
