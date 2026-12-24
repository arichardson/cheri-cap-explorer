#ifndef WASM_SHIM_STRING_H
#define WASM_SHIM_STRING_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
#ifdef __cplusplus
}
#endif
#endif
