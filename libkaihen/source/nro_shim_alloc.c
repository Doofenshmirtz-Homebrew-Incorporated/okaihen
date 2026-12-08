/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Allocator forwarding shim for kaiHEN .nro plugins.
 * Routes standard C / newlib heap allocations to plugin-host's shared heap.
 */
#include <kaihen/plugin_nro.h>
#include <errno.h>
#include <stdint.h>

#ifdef __SWITCH__
#include <reent.h>

void* malloc(size_t size) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->alloc) ? api->alloc(size) : NULL;
}

void* calloc(size_t nmemb, size_t size) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->calloc) ? api->calloc(nmemb, size) : NULL;
}

void* realloc(void* ptr, size_t size) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->realloc) ? api->realloc(ptr, size) : NULL;
}

void free(void* ptr) {
    if (!ptr)
        return;
    const KaihenHostApi* api = kaihenNroHostApi();
    if (api && api->free)
        api->free(ptr);
}

void* memalign(size_t alignment, size_t size) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->aligned_alloc) ? api->aligned_alloc(alignment, size) : NULL;
}

void* aligned_alloc(size_t alignment, size_t size) {
    return memalign(alignment, size);
}

int posix_memalign(void** memptr, size_t alignment, size_t size) {
    if (alignment < sizeof(void*) || (alignment & (alignment - 1)) != 0)
        return EINVAL;
    void* p = memalign(alignment, size);
    if (!p)
        return ENOMEM;
    *memptr = p;
    return 0;
}

void* _malloc_r(struct _reent* r, size_t size) {
    (void)r;
    return malloc(size);
}

void* _calloc_r(struct _reent* r, size_t nmemb, size_t size) {
    (void)r;
    return calloc(nmemb, size);
}

void* _realloc_r(struct _reent* r, void* ptr, size_t size) {
    (void)r;
    return realloc(ptr, size);
}

void _free_r(struct _reent* r, void* ptr) {
    (void)r;
    free(ptr);
}

void* _memalign_r(struct _reent* r, size_t alignment, size_t size) {
    (void)r;
    return memalign(alignment, size);
}

#else

/* Host-testable prefixed wrappers validating identical forwarding logic. */
void* kaihenNroShimMalloc(size_t size) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->alloc) ? api->alloc(size) : NULL;
}

void* kaihenNroShimCalloc(size_t nmemb, size_t size) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->calloc) ? api->calloc(nmemb, size) : NULL;
}

void* kaihenNroShimRealloc(void* ptr, size_t size) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->realloc) ? api->realloc(ptr, size) : NULL;
}

void kaihenNroShimFree(void* ptr) {
    if (!ptr)
        return;
    const KaihenHostApi* api = kaihenNroHostApi();
    if (api && api->free)
        api->free(ptr);
}

void* kaihenNroShimAlignedAlloc(size_t alignment, size_t size) {
    const KaihenHostApi* api = kaihenNroHostApi();
    return (api && api->aligned_alloc) ? api->aligned_alloc(alignment, size) : NULL;
}

#endif
