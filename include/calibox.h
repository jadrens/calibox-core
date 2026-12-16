#ifndef CALIBOX_H
#define CALIBOX_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* All callbacks may run on Rust worker threads and must be thread-safe.
 * Do not retain borrowed strings, buffers or sockets. Do not unwind across C.
 * JNI hosts must attach worker threads to the VM before calling Java. */
typedef struct {
    void *context;
    /* Required. Return 1 on successful VpnService.protect(fd), 0 on failure. */
    int32_t (*protect)(void *, int32_t fd);
    /* Optional. Protocol 6 or 17, endpoints IPv4:port or [IPv6]:port. Negative means unknown. */
    int32_t (*resolve_uid)(void *, int32_t protocol, const char *source, const char *target);
    /* Optional. Write up to capacity UTF-8 bytes without a NUL. Return the byte
     * count, or 0 on ambiguous UID, unknown package or insufficient space. */
    size_t (*resolve_package)(void *, uint32_t uid, uint8_t *buffer, size_t capacity);
    /* Optional. Called exactly once for every non-null table, including failures. */
    void (*release)(void *);
} CaliboxHostV1;

/* Blocking, one runtime per library. Pass a UTF-8 YAML path, a nonblocking raw
 * IP TUN (MTU 1500), and the read end of a pipe. Write to the pipe to stop.
 * Keep both descriptors open until return. The caller closes the originals.
 * The context must live until release, or until return if release is NULL.
 * Returns 0 on stop, -1 on invalid arguments, -2 on a resource conflict,
 * -3 on configuration or runtime failure, -4 on a caught Rust panic. */
int32_t calibox_run_v1(const char *path, int32_t tun, int32_t stop, const CaliboxHostV1 *host);
#ifdef __cplusplus
}
#endif
#endif
