#ifndef QUICBRASLET_IOS_H
#define QUICBRASLET_IOS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Start the QuicBraslet iOS local SOCKS5 TCP+UDP core engine.
 *
 * @param config_json    UTF-8 JSON configuration string.
 * @param out_socks_port Output pointer receiving the bound 127.0.0.1 ephemeral port.
 * @param err_buf        Optional output buffer for UTF-8 error details on failure.
 * @param err_len        Capacity of err_buf in bytes.
 * @return 0 on success, non-zero error code on failure.
 */
int32_t qb_ios_start(const char *config_json,
                     uint16_t *out_socks_port,
                     char *err_buf,
                     size_t err_len);

/**
 * Stop the running QuicBraslet iOS engine cleanly and release sockets and worker threads.
 */
void qb_ios_stop(void);

/**
 * Update the active physical outbound interface index (e.g. en0 or pdp_ip0) used with
 * IP_BOUND_IF / IPV6_BOUND_IF on iOS to prevent routing loops back into utun.
 */
void qb_ios_set_outbound_iface(uint32_t ifindex);

/**
 * Write a UTF-8 JSON snapshot of live core metrics and secret-redacted logs into out_buf.
 *
 * @param out_buf Output buffer (may be NULL to query required byte length).
 * @param out_len Capacity of out_buf in bytes (including NUL terminator).
 * @return Number of bytes written (excluding NUL), or required byte count when truncated.
 */
size_t qb_ios_status_json(char *out_buf, size_t out_len);

/**
 * Clear the in-memory ring buffer of core operational logs.
 */
void qb_ios_clear_logs(void);

#ifdef __cplusplus
}
#endif

#endif /* QUICBRASLET_IOS_H */
