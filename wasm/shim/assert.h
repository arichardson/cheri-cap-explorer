#ifndef WASM_SHIM_ASSERT_H
#define WASM_SHIM_ASSERT_H
#if !defined(__cplusplus) && !defined(static_assert)
#define static_assert _Static_assert
#endif
#define assert(x) ((void)0)
#endif
