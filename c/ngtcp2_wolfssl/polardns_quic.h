#ifndef POLARDNS_QUIC_H
#define POLARDNS_QUIC_H

#include <stdint.h>
#include <stddef.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#endif
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include "ngtcp2/ngtcp2_crypto_wolfssl.h"
#include <nghttp3/nghttp3.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/quic.h>

#ifdef __cplusplus
extern "C" {
#endif

void polardns_ngtcp2_default_settings(ngtcp2_settings *settings);
void polardns_ngtcp2_default_transport_params(ngtcp2_transport_params *params);

void polardns_ngtcp2_init_client_callbacks(
    ngtcp2_callbacks *cb,
    ngtcp2_recv_stream_data recv_stream_data,
    ngtcp2_acked_stream_data_offset acked_stream_data_offset,
    ngtcp2_stream_close stream_close,
    ngtcp2_extend_max_streams extend_max_local_streams_bidi,
    ngtcp2_handshake_completed handshake_completed
);

void polardns_ngtcp2_init_server_callbacks(
    ngtcp2_callbacks *cb,
    ngtcp2_recv_stream_data recv_stream_data,
    ngtcp2_acked_stream_data_offset acked_stream_data_offset,
    ngtcp2_stream_close stream_close,
    ngtcp2_stream_open stream_open,
    ngtcp2_handshake_completed handshake_completed
);

int polardns_ngtcp2_client_new(
    ngtcp2_conn **pconn,
    const ngtcp2_cid *dcid,
    const ngtcp2_cid *scid,
    const ngtcp2_path *path,
    uint32_t version,
    const ngtcp2_callbacks *callbacks,
    const ngtcp2_settings *settings,
    const ngtcp2_transport_params *params,
    void *user_data
);

int polardns_ngtcp2_server_new(
    ngtcp2_conn **pconn,
    const ngtcp2_cid *dcid,
    const ngtcp2_cid *scid,
    const ngtcp2_path *path,
    uint32_t version,
    const ngtcp2_callbacks *callbacks,
    const ngtcp2_settings *settings,
    const ngtcp2_transport_params *params,
    void *user_data
);

void polardns_nghttp3_default_settings(nghttp3_settings *settings);

int polardns_nghttp3_client_new(
    nghttp3_conn **pconn,
    const nghttp3_callbacks *callbacks,
    const nghttp3_settings *settings,
    void *user_data
);

int polardns_nghttp3_server_new(
    nghttp3_conn **pconn,
    const nghttp3_callbacks *callbacks,
    const nghttp3_settings *settings,
    void *user_data
);

// High-level client SSL_CTX cache helpers & resolution routines
WOLFSSL_CTX *polardns_quic_client_ctx_new(
    int is_doh3,
    int insecure_skip_verify,
    const char *ca_certs
);

void polardns_quic_client_ctx_free(WOLFSSL_CTX *ctx);

int polardns_quic_client_doq(
    WOLFSSL_CTX *shared_ctx,
    const struct sockaddr *remote_addr,
    socklen_t remote_addrlen,
    const char *hostname,
    int insecure_skip_verify,
    const char *ca_certs,
    const uint8_t *query,
    size_t query_len,
    uint8_t *resp_buf,
    size_t resp_buf_cap,
    size_t *out_resp_len,
    uint64_t timeout_ms,
    const volatile uint8_t *cancel_flag,
    int cancel_fd,
    uint32_t *out_rtt_ms
);

int polardns_quic_client_doh3(
    WOLFSSL_CTX *shared_ctx,
    const struct sockaddr *remote_addr,
    socklen_t remote_addrlen,
    const char *hostname,
    uint16_t port,
    const char *path,
    const char *user_agent,
    int insecure_skip_verify,
    const char *ca_certs,
    const uint8_t *query,
    size_t query_len,
    uint8_t *resp_buf,
    size_t resp_buf_cap,
    size_t *out_resp_len,
    uint64_t timeout_ms,
    const volatile uint8_t *cancel_flag,
    int cancel_fd,
    uint32_t *out_rtt_ms
);

// Server helper routines
WOLFSSL_CTX *polardns_quic_server_ctx_new(
    int is_doh3,
    void *user_arg,
    CallbackSniRecv sni_cb
);

int polardns_quic_server_load_cert(
    WOLFSSL_CTX *ctx,
    const char *cert_file,
    const char *key_file
);

void polardns_quic_server_set_sni_arg(
    WOLFSSL_CTX *ctx,
    void *user_arg
);

// High-level QUIC server connection manager
typedef struct polardns_quic_server polardns_quic_server_t;

typedef void (*polardns_quic_server_query_cb)(
    uint64_t conn_id,
    int64_t stream_id,
    const uint8_t *query,
    size_t query_len,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen,
    void *user_data
);

polardns_quic_server_t *polardns_quic_server_new(
    int fd,
    int is_doh3,
    WOLFSSL_CTX *default_ctx,
    uint32_t idle_timeout_ms,
    polardns_quic_server_query_cb query_cb,
    void *user_data
);

void polardns_quic_server_free(polardns_quic_server_t *server);

int polardns_quic_server_process_datagram(
    polardns_quic_server_t *server,
    const uint8_t *data,
    size_t datalen,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen
);

int polardns_quic_server_send_response(
    polardns_quic_server_t *server,
    uint64_t conn_id,
    int64_t stream_id,
    const uint8_t *resp,
    size_t resp_len
);

int polardns_quic_server_drive(
    polardns_quic_server_t *server,
    int *out_timeout_ms
);

void polardns_quic_server_set_max_conns(
    polardns_quic_server_t *server,
    size_t max_conns
);

void polardns_quic_server_set_limits(
    polardns_quic_server_t *server,
    uint64_t max_conn_window,
    uint64_t max_stream_window,
    uint64_t max_streams_bidi,
    uint64_t max_header_list_size
);

void polardns_quic_server_set_doh_path(
    polardns_quic_server_t *server,
    const char *doh_path
);

int polardns_quic_server_reset_stream(
    polardns_quic_server_t *server,
    uint64_t conn_id,
    int64_t stream_id
);

#ifdef __cplusplus
}
#endif

#endif /* POLARDNS_QUIC_H */
