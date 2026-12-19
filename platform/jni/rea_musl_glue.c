#include <stddef.h>
extern int *__errno(void);
extern int strerror_r(int, char *, size_t);
extern int memcmp(const void *, const void *, size_t);
int *__errno_location(void) { return __errno(); }
int bcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
int __xpg_strerror_r(int err, char *buf, size_t len) { return strerror_r(err, buf, len); }
