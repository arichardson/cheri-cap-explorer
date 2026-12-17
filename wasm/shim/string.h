#ifndef WASM_SHIM_STRING_H
#define WASM_SHIM_STRING_H
#include <stddef.h>
static inline void *memset(void *dst, int c, size_t n) {
  unsigned char *p = (unsigned char *)dst;
  for (size_t i = 0; i < n; i++) p[i] = (unsigned char)c;
  return dst;
}
static inline void *memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dst;
  const unsigned char *s = (const unsigned char *)src;
  for (size_t i = 0; i < n; i++) d[i] = s[i];
  return dst;
}
#endif
