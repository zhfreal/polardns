#define _POSIX_C_SOURCE 200112L
#include "polardns_quic.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define SERVER_MAX_SCIDS 8

static uint64_t get_ts_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int is_ip_address(const char *host) {
    if (!host || !host[0]) return 0;
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) return 1;
    if (inet_pton(AF_INET6, host, &a6) == 1) return 1;
    return 0;
}

static void send_conn_close(int fd, ngtcp2_conn *conn, ngtcp2_path *path,
                            const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                            int is_server, uint64_t app_err, int is_app_err) {
    if (!conn) return;
    if (ngtcp2_conn_in_closing_period(conn) || ngtcp2_conn_in_draining_period(conn)) {
        return;
    }
    ngtcp2_ccerr ccerr;
    if (is_app_err) {
        ngtcp2_ccerr_set_application_error(&ccerr, app_err, NULL, 0);
    } else {
        ngtcp2_ccerr_default(&ccerr);
    }
    uint8_t pkt[1452];
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_ssize nwrite = ngtcp2_conn_write_connection_close(
        conn, path, &pi, pkt, sizeof(pkt), &ccerr, get_ts_ns());
    if (nwrite > 0) {
        if (is_server && peer_addr) {
            (void)sendto(fd, pkt, (size_t)nwrite, 0, peer_addr, peer_addrlen);
        } else {
            (void)send(fd, pkt, (size_t)nwrite, 0);
        }
    }
}

static void rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx) {
    (void)rand_ctx;
    wolfSSL_RAND_bytes(dest, (int)destlen);
}

static int get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                    uint8_t *token, size_t cidlen, void *user_data) {
    (void)conn;
    (void)user_data;
    if (wolfSSL_RAND_bytes(cid->data, (int)cidlen) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    if (token) {
        if (wolfSSL_RAND_bytes(token, 16) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

void polardns_ngtcp2_default_settings(ngtcp2_settings *settings) {
    ngtcp2_settings_default(settings);
}

void polardns_ngtcp2_default_transport_params(ngtcp2_transport_params *params) {
    ngtcp2_transport_params_default(params);
}

void polardns_ngtcp2_init_client_callbacks(
    ngtcp2_callbacks *cb,
    ngtcp2_recv_stream_data recv_stream_data,
    ngtcp2_acked_stream_data_offset acked_stream_data_offset,
    ngtcp2_stream_close stream_close,
    ngtcp2_extend_max_streams extend_max_local_streams_bidi,
    ngtcp2_handshake_completed handshake_completed
) {
    memset(cb, 0, sizeof(*cb));
    cb->client_initial = ngtcp2_crypto_client_initial_cb;
    cb->recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb->encrypt = ngtcp2_crypto_encrypt_cb;
    cb->decrypt = ngtcp2_crypto_decrypt_cb;
    cb->hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb->recv_retry = ngtcp2_crypto_recv_retry_cb;
    cb->rand = rand_cb;
    cb->get_new_connection_id = get_new_connection_id_cb;
    cb->update_key = ngtcp2_crypto_update_key_cb;
    cb->delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb->delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb->version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    cb->get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;

    cb->recv_stream_data = recv_stream_data;
    cb->acked_stream_data_offset = acked_stream_data_offset;
    cb->stream_close = stream_close;
    cb->extend_max_local_streams_bidi = extend_max_local_streams_bidi;
    cb->handshake_completed = handshake_completed;
}

typedef struct server_conn_state server_conn_state_t;

static int server_get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                           uint8_t *token, size_t cidlen, void *user_data);

void polardns_ngtcp2_init_server_callbacks(
    ngtcp2_callbacks *cb,
    ngtcp2_recv_stream_data recv_stream_data,
    ngtcp2_acked_stream_data_offset acked_stream_data_offset,
    ngtcp2_stream_close stream_close,
    ngtcp2_stream_open stream_open,
    ngtcp2_handshake_completed handshake_completed
) {
    memset(cb, 0, sizeof(*cb));
    cb->recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    cb->recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb->encrypt = ngtcp2_crypto_encrypt_cb;
    cb->decrypt = ngtcp2_crypto_decrypt_cb;
    cb->hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb->rand = rand_cb;
    cb->get_new_connection_id = server_get_new_connection_id_cb;
    cb->update_key = ngtcp2_crypto_update_key_cb;
    cb->delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb->delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb->version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    cb->get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;

    cb->recv_stream_data = recv_stream_data;
    cb->acked_stream_data_offset = acked_stream_data_offset;
    cb->stream_close = stream_close;
    cb->stream_open = stream_open;
    cb->handshake_completed = handshake_completed;
}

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
) {
    return ngtcp2_conn_client_new(pconn, dcid, scid, path, version, callbacks, settings, params, NULL, user_data);
}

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
) {
    return ngtcp2_conn_server_new(pconn, dcid, scid, path, version, callbacks, settings, params, NULL, user_data);
}

void polardns_nghttp3_default_settings(nghttp3_settings *settings) {
    nghttp3_settings_default(settings);
}

int polardns_nghttp3_client_new(
    nghttp3_conn **pconn,
    const nghttp3_callbacks *callbacks,
    const nghttp3_settings *settings,
    void *user_data
) {
    return nghttp3_conn_client_new(pconn, callbacks, settings, NULL, user_data);
}

int polardns_nghttp3_server_new(
    nghttp3_conn **pconn,
    const nghttp3_callbacks *callbacks,
    const nghttp3_settings *settings,
    void *user_data
) {
    return nghttp3_conn_server_new(pconn, callbacks, settings, NULL, user_data);
}

// --------------------------------------------------------------------------------
// DoQ Client Implementation
// --------------------------------------------------------------------------------

typedef struct {
    ngtcp2_conn *conn;
    WOLFSSL *ssl;
    ngtcp2_crypto_conn_ref conn_ref;
    int64_t stream_id;
    const uint8_t *req_buf;
    size_t req_len;
    size_t req_offset;
    uint8_t *resp_buf;
    size_t resp_cap;
    size_t resp_len;
    int resp_overflow;
    int done;
    int stream_err;
    int handshake_done;
    int alpn_checked;
} client_doq_ctx_t;

static ngtcp2_conn *client_doq_get_conn(ngtcp2_crypto_conn_ref *ref) {
    client_doq_ctx_t *ctx = (client_doq_ctx_t *)ref->user_data;
    return ctx->conn;
}

static int client_doq_recv_stream_data(
    ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t offset, const uint8_t *data, size_t datalen,
    void *user_data, void *stream_user_data) {
    (void)offset; (void)stream_user_data;
    client_doq_ctx_t *ctx = (client_doq_ctx_t *)user_data;
    if (stream_id == ctx->stream_id) {
        if (datalen > 0) {
            if (ctx->resp_len + datalen <= ctx->resp_cap) {
                memcpy(ctx->resp_buf + ctx->resp_len, data, datalen);
                ctx->resp_len += datalen;
            } else {
                ctx->resp_overflow = 1;
            }
            ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
            ngtcp2_conn_extend_max_offset(conn, datalen);
        }
        if (flags & NGTCP2_WRITE_STREAM_FLAG_FIN) {
            ctx->done = 1;
        }
    }
    return 0;
}

static int client_doq_acked_stream_data_offset(
    ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
    uint64_t datalen, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_id; (void)offset; (void)datalen;
    (void)user_data; (void)stream_user_data;
    return 0;
}

static int client_doq_stream_close(
    ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)flags; (void)stream_user_data;
    client_doq_ctx_t *ctx = (client_doq_ctx_t *)user_data;
    if (stream_id == ctx->stream_id) {
        if (app_error_code != 0) {
            ctx->stream_err = 1;
        }
        ctx->done = 1;
    }
    return 0;
}

static int client_doq_handshake_completed(ngtcp2_conn *conn, void *user_data) {
    (void)conn;
    client_doq_ctx_t *ctx = (client_doq_ctx_t *)user_data;
    ctx->handshake_done = 1;
    return 0;
}

static void client_doq_write(int fd, client_doq_ctx_t *ctx, ngtcp2_path *path) {
    ngtcp2_pkt_info pi;
    uint8_t pkt[1452];

    while (ctx->req_offset < ctx->req_len) {
        memset(&pi, 0, sizeof(pi));
        ngtcp2_vec vec;
        vec.base = (uint8_t *)(ctx->req_buf + ctx->req_offset);
        vec.len = ctx->req_len - ctx->req_offset;
        ngtcp2_ssize pdatalen = 0;
        uint64_t ts = get_ts_ns();
        ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
            ctx->conn, path, &pi, pkt, sizeof(pkt), &pdatalen,
            NGTCP2_WRITE_STREAM_FLAG_FIN, ctx->stream_id,
            &vec, 1, ts);
        if (pdatalen > 0) {
            ctx->req_offset += (size_t)pdatalen;
        }
        if (nwrite > 0) {
            (void)send(fd, pkt, (size_t)nwrite, 0);
        } else if (nwrite < 0) {
            break;
        }
        if (pdatalen == 0 && nwrite <= 0) break;
    }

    while (1) {
        memset(&pi, 0, sizeof(pi));
        uint64_t ts = get_ts_ns();
        ngtcp2_ssize nwrite = ngtcp2_conn_write_pkt(ctx->conn, path, &pi, pkt, sizeof(pkt), ts);
        if (nwrite <= 0) break;
        (void)send(fd, pkt, (size_t)nwrite, 0);
    }
}

int polardns_quic_client_doq(
    const struct sockaddr *remote_addr,
    socklen_t remote_addrlen,
    const char *hostname,
    int insecure_skip_verify,
    const uint8_t *query,
    size_t query_len,
    uint8_t *resp_buf,
    size_t resp_buf_cap,
    size_t *out_resp_len,
    uint64_t timeout_ms,
    const volatile int *cancel_flag,
    int cancel_fd,
    uint32_t *out_rtt_ms
) {
    if (!remote_addr || !query || query_len < 12 || query_len > 4096 || !resp_buf || resp_buf_cap < 12 || !out_resp_len) {
        return -1;
    }
    uint64_t t0 = get_ts_ns();
    uint64_t deadline = t0 + timeout_ms * 1000000ULL;

    int domain = remote_addr->sa_family;
    int fd = socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    if (connect(fd, remote_addr, remote_addrlen) != 0) {
        close(fd);
        return -1;
    }

    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!ctx) {
        close(fd);
        return -1;
    }
    if (ngtcp2_crypto_wolfssl_configure_client_context(ctx) != 0) {
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }

    if (insecure_skip_verify) {
        wolfSSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        wolfSSL_CTX_set_default_verify_paths(ctx);
        wolfSSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }

    const unsigned char alpn[] = "\x03doq";
    wolfSSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1);

    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (!ssl) {
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    wolfSSL_set_connect_state(ssl);
    if (hostname && hostname[0]) {
        if (!is_ip_address(hostname)) {
            wolfSSL_set1_host(ssl, hostname);
            wolfSSL_UseSNI(ssl, 0, (void *)hostname, (unsigned short)strlen(hostname));
        } else {
            WOLFSSL_X509_VERIFY_PARAM *param = wolfSSL_get0_param(ssl);
            if (param) {
                wolfSSL_X509_VERIFY_PARAM_set1_ip_asc(param, hostname);
            }
        }
    }

    client_doq_ctx_t doq_ctx;
    memset(&doq_ctx, 0, sizeof(doq_ctx));
    doq_ctx.ssl = ssl;
    doq_ctx.conn_ref.get_conn = client_doq_get_conn;
    doq_ctx.conn_ref.user_data = &doq_ctx;
    wolfSSL_set_app_data(ssl, &doq_ctx.conn_ref);

    uint8_t *req_buf = (uint8_t *)malloc(query_len + 2);
    if (!req_buf) {
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    req_buf[0] = (uint8_t)(query_len >> 8);
    req_buf[1] = (uint8_t)(query_len & 0xFF);
    memcpy(req_buf + 2, query, query_len);
    // RFC 9250 section 4.2.1: Transaction ID MUST/SHOULD be set to 0 in DoQ query
    req_buf[2] = 0;
    req_buf[3] = 0;

    doq_ctx.req_buf = req_buf;
    doq_ctx.req_len = query_len + 2;
    doq_ctx.resp_buf = resp_buf;
    doq_ctx.resp_cap = resp_buf_cap;

    ngtcp2_callbacks cb;
    polardns_ngtcp2_init_client_callbacks(
        &cb,
        client_doq_recv_stream_data,
        client_doq_acked_stream_data_offset,
        client_doq_stream_close,
        NULL,
        client_doq_handshake_completed
    );

    ngtcp2_settings settings;
    polardns_ngtcp2_default_settings(&settings);

    ngtcp2_transport_params params;
    polardns_ngtcp2_default_transport_params(&params);
    params.initial_max_data = 1048576;
    params.initial_max_stream_data_bidi_local = 262144;
    params.initial_max_stream_data_bidi_remote = 262144;
    params.initial_max_stream_data_uni = 262144;
    params.initial_max_streams_bidi = 100;
    params.initial_max_streams_uni = 100;
    params.max_idle_timeout = timeout_ms * NGTCP2_MILLISECONDS;

    ngtcp2_cid dcid, scid;
    dcid.datalen = 16;
    scid.datalen = 16;
    wolfSSL_RAND_bytes(dcid.data, (int)dcid.datalen);
    wolfSSL_RAND_bytes(scid.data, (int)scid.datalen);

    struct sockaddr_storage local_sa;
    socklen_t local_salen = sizeof(local_sa);
    memset(&local_sa, 0, sizeof(local_sa));
    getsockname(fd, (struct sockaddr *)&local_sa, &local_salen);

    ngtcp2_path path;
    path.local.addr = (struct sockaddr *)&local_sa;
    path.local.addrlen = local_salen;
    path.remote.addr = (struct sockaddr *)remote_addr;
    path.remote.addrlen = remote_addrlen;

    int rv = polardns_ngtcp2_client_new(
        &doq_ctx.conn,
        &dcid,
        &scid,
        &path,
        NGTCP2_PROTO_VER_V1,
        &cb,
        &settings,
        &params,
        &doq_ctx
    );
    if (rv != 0) {
        free(req_buf);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(doq_ctx.conn, ssl);

    ngtcp2_conn_open_bidi_stream(doq_ctx.conn, &doq_ctx.stream_id, NULL);

    uint8_t *pkt_buf = (uint8_t *)malloc(65536);
    if (!pkt_buf) {
        free(req_buf);
        ngtcp2_conn_del(doq_ctx.conn);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }

    int result = -1;

    while (1) {
        if (cancel_flag && *cancel_flag) {
            result = -2;
            break;
        }
        uint64_t now = get_ts_ns();
        if (now >= deadline) {
            result = -1;
            break;
        }

        // ALPN check once handshake is done
        if (doq_ctx.handshake_done && !doq_ctx.alpn_checked) {
            doq_ctx.alpn_checked = 1;
            const unsigned char *alpn_sel = NULL;
            unsigned int alpn_len = 0;
            wolfSSL_get0_alpn_selected(ssl, &alpn_sel, &alpn_len);
            if (!alpn_sel || alpn_len != 3 || memcmp(alpn_sel, "doq", 3) != 0) {
                result = -1;
                break;
            }
        }

        client_doq_write(fd, &doq_ctx, &path);

        if (doq_ctx.stream_err || doq_ctx.resp_overflow) {
            result = -1;
            break;
        }

        if (doq_ctx.done) {
            if (doq_ctx.resp_len >= 2) {
                uint16_t wire_len = ((uint16_t)resp_buf[0] << 8) | resp_buf[1];
                if (wire_len >= 12 && doq_ctx.resp_len >= (size_t)(2 + wire_len)) {
                    if (wire_len <= resp_buf_cap) {
                        memmove(resp_buf, resp_buf + 2, wire_len);
                        // Restore original query ID
                        resp_buf[0] = query[0];
                        resp_buf[1] = query[1];
                        *out_resp_len = wire_len;
                        if (out_rtt_ms) {
                            *out_rtt_ms = (uint32_t)((get_ts_ns() - t0) / 1000000ULL);
                        }
                        result = 0;
                    }
                    break;
                }
            }
        }

        if (ngtcp2_conn_in_closing_period(doq_ctx.conn) ||
            ngtcp2_conn_in_draining_period(doq_ctx.conn)) {
            break;
        }

        now = get_ts_ns();
        uint64_t expiry = ngtcp2_conn_get_expiry(doq_ctx.conn);
        if (expiry != UINT64_MAX && expiry <= now) {
            ngtcp2_conn_handle_expiry(doq_ctx.conn, now);
            client_doq_write(fd, &doq_ctx, &path);
            now = get_ts_ns();
            expiry = ngtcp2_conn_get_expiry(doq_ctx.conn);
        }

        uint64_t poll_timeout_ns = deadline > now ? (deadline - now) : 0;
        if (expiry != UINT64_MAX && expiry > now) {
            uint64_t to_expiry = expiry - now;
            if (to_expiry < poll_timeout_ns) {
                poll_timeout_ns = to_expiry;
            }
        }

        int poll_timeout_ms = (int)(poll_timeout_ns / 1000000ULL);
        if (poll_timeout_ms < 1) poll_timeout_ms = 1;
        if (poll_timeout_ms > 100) poll_timeout_ms = 100;

        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        nfds_t nfds = 1;
        if (cancel_fd >= 0) {
            pfds[1].fd = cancel_fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }

        int poll_res = poll(pfds, nfds, poll_timeout_ms);
        if (cancel_fd >= 0 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP))) {
            result = -2;
            break;
        }
        if (poll_res > 0 && (pfds[0].revents & POLLIN)) {
            while (1) {
                ssize_t nread = recv(fd, pkt_buf, 65536, 0);
                if (nread <= 0) break;
                ngtcp2_pkt_info pi;
                memset(&pi, 0, sizeof(pi));
                int read_rc = ngtcp2_conn_read_pkt(doq_ctx.conn, &path, &pi, pkt_buf, (size_t)nread, get_ts_ns());
                if (read_rc != 0) break;
            }
        } else if (poll_res < 0 && errno != EINTR) {
            break;
        }
    }

    send_conn_close(fd, doq_ctx.conn, &path, NULL, 0, 0, (result == 0) ? 0 : 1, (result == 0) ? 1 : 0);

    free(pkt_buf);
    free(req_buf);
    ngtcp2_conn_del(doq_ctx.conn);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    close(fd);

    return result;
}

// --------------------------------------------------------------------------------
// DoH3 Client Implementation
// --------------------------------------------------------------------------------

typedef struct {
    ngtcp2_conn *conn;
    WOLFSSL *ssl;
    ngtcp2_crypto_conn_ref conn_ref;
    nghttp3_conn *h3;
    int64_t req_stream_id;
    int64_t ctrl_stream_id;
    int64_t qenc_stream_id;
    int64_t qdec_stream_id;
    const uint8_t *query;
    size_t query_len;
    size_t query_sent;
    uint8_t *resp_buf;
    size_t resp_cap;
    size_t resp_len;
    int resp_overflow;
    int status_code;
    int streams_opened;
    int req_submitted;
    int handshake_done;
    int alpn_checked;
    int done;
} client_doh3_ctx_t;

static ngtcp2_conn *client_doh3_get_conn(ngtcp2_crypto_conn_ref *ref) {
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)ref->user_data;
    return ctx->conn;
}

static nghttp3_ssize doh3_read_data_cb(
    nghttp3_conn *conn, int64_t stream_id,
    nghttp3_vec *vec, size_t veccnt,
    uint32_t *pflags, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_id; (void)stream_user_data;
    if (veccnt == 0) return 0;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    if (ctx->query_sent >= ctx->query_len) {
        *pflags = NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }
    size_t rem = ctx->query_len - ctx->query_sent;
    vec[0].base = (uint8_t *)(ctx->query + ctx->query_sent);
    vec[0].len = rem;
    ctx->query_sent = ctx->query_len;
    *pflags = NGHTTP3_DATA_FLAG_EOF;
    return (nghttp3_ssize)rem;
}

static int doh3_recv_data_cb(
    nghttp3_conn *conn, int64_t stream_id,
    const uint8_t *data, size_t datalen,
    void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    if (datalen > 0) {
        if (ctx->resp_len + datalen <= ctx->resp_cap) {
            memcpy(ctx->resp_buf + ctx->resp_len, data, datalen);
            ctx->resp_len += datalen;
        } else {
            ctx->resp_overflow = 1;
        }
        ngtcp2_conn_extend_max_stream_offset(ctx->conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(ctx->conn, datalen);
    }
    return 0;
}

static int doh3_recv_header_cb(
    nghttp3_conn *conn, int64_t stream_id,
    int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value,
    uint8_t flags, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_id; (void)flags; (void)name; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        if (v.len > 0) {
            ctx->status_code = atoi((const char *)v.base);
        }
    }
    return 0;
}

static int doh3_deferred_consume_cb(
    nghttp3_conn *conn, int64_t stream_id,
    size_t consumed, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    ngtcp2_conn_extend_max_stream_offset(ctx->conn, stream_id, consumed);
    ngtcp2_conn_extend_max_offset(ctx->conn, consumed);
    return 0;
}

static int doh3_stop_sending_cb(
    nghttp3_conn *conn, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    ngtcp2_conn_shutdown_stream_read(ctx->conn, 0, stream_id, app_error_code);
    return 0;
}

static int doh3_reset_stream_cb(
    nghttp3_conn *conn, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    ngtcp2_conn_shutdown_stream_write(ctx->conn, 0, stream_id, app_error_code);
    return 0;
}

static int doh3_end_stream_cb(
    nghttp3_conn *conn, int64_t stream_id,
    void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_id; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    ctx->done = 1;
    return 0;
}

static int client_doh3_recv_stream_data(
    ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t offset, const uint8_t *data, size_t datalen,
    void *user_data, void *stream_user_data) {
    (void)offset; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    int fin = (flags & NGTCP2_WRITE_STREAM_FLAG_FIN) ? 1 : 0;
    nghttp3_ssize nconsumed = nghttp3_conn_read_stream(ctx->h3, stream_id, data, datalen, fin);
    if (nconsumed < 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (size_t)nconsumed);
    ngtcp2_conn_extend_max_offset(conn, (size_t)nconsumed);
    return 0;
}

static int client_doh3_acked_stream_data(
    ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
    uint64_t datalen, void *user_data, void *stream_user_data) {
    (void)conn; (void)offset; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    nghttp3_conn_add_ack_offset(ctx->h3, stream_id, (size_t)datalen);
    return 0;
}

static int client_doh3_stream_close(
    ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)flags; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    if (ctx->h3) {
        nghttp3_conn_close_stream(ctx->h3, stream_id, app_error_code);
    }
    if (stream_id == ctx->req_stream_id) {
        ctx->done = 1;
    }
    return 0;
}

static int client_doh3_handshake_completed(ngtcp2_conn *conn, void *user_data) {
    (void)conn;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    ctx->handshake_done = 1;
    return 0;
}

static void client_doh3_setup_streams(client_doh3_ctx_t *ctx) {
    if (ctx->streams_opened) return;
    if (ngtcp2_conn_open_uni_stream(ctx->conn, &ctx->ctrl_stream_id, NULL) != 0) return;
    if (ngtcp2_conn_open_uni_stream(ctx->conn, &ctx->qenc_stream_id, NULL) != 0) return;
    if (ngtcp2_conn_open_uni_stream(ctx->conn, &ctx->qdec_stream_id, NULL) != 0) return;
    nghttp3_conn_bind_control_stream(ctx->h3, ctx->ctrl_stream_id);
    nghttp3_conn_bind_qpack_streams(ctx->h3, ctx->qenc_stream_id, ctx->qdec_stream_id);
    ctx->streams_opened = 1;
}

static void client_doh3_submit_request(
    client_doh3_ctx_t *ctx,
    const char *authority,
    const char *path,
    const char *user_agent
) {
    if (!ctx->streams_opened || ctx->req_submitted) return;
    if (ngtcp2_conn_open_bidi_stream(ctx->conn, &ctx->req_stream_id, NULL) != 0) return;

    char clen_buf[32];
    snprintf(clen_buf, sizeof(clen_buf), "%zu", ctx->query_len);

    nghttp3_nv nva[16];
    size_t nvlen = 0;

    #define SET_NV(name_str, val_str) do { \
        nva[nvlen].name = (uint8_t *)(name_str); \
        nva[nvlen].namelen = strlen(name_str); \
        nva[nvlen].value = (uint8_t *)(val_str); \
        nva[nvlen].valuelen = strlen(val_str); \
        nva[nvlen].flags = NGHTTP3_NV_FLAG_NONE; \
        nvlen++; \
    } while (0)

    SET_NV(":method", "POST");
    SET_NV(":scheme", "https");
    SET_NV(":authority", authority);
    SET_NV(":path", path);
    SET_NV("content-type", "application/dns-message");
    SET_NV("accept", "application/dns-message");
    SET_NV("content-length", clen_buf);
    if (user_agent && user_agent[0]) {
        SET_NV("user-agent", user_agent);
    }
    #undef SET_NV

    nghttp3_data_reader dr;
    dr.read_data = doh3_read_data_cb;

    if (nghttp3_conn_submit_request(ctx->h3, ctx->req_stream_id, nva, nvlen, &dr, ctx) == 0) {
        ctx->req_submitted = 1;
    }
}

static void client_doh3_write(int fd, client_doh3_ctx_t *ctx, ngtcp2_path *path) {
    ngtcp2_pkt_info pi;
    uint8_t pkt[1452];

    while (ctx->streams_opened) {
        int64_t stream_id = -1;
        int fin = 0;
        nghttp3_vec svec[16];
        nghttp3_ssize sveccnt = nghttp3_conn_writev_stream(ctx->h3, &stream_id, &fin, svec, 16);
        if (sveccnt <= 0) break;

        ngtcp2_vec tvec[16];
        for (int i = 0; i < (int)sveccnt; i++) {
            tvec[i].base = svec[i].base;
            tvec[i].len = svec[i].len;
        }
        ngtcp2_ssize pdatalen = 0;
        uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
        uint64_t ts = get_ts_ns();
        memset(&pi, 0, sizeof(pi));
        ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
            ctx->conn, path, &pi, pkt, sizeof(pkt), &pdatalen,
            flags, stream_id, tvec, (size_t)sveccnt, ts);
        if (pdatalen > 0) {
            nghttp3_conn_add_write_offset(ctx->h3, stream_id, (size_t)pdatalen);
        }
        if (nwrite > 0) {
            (void)send(fd, pkt, (size_t)nwrite, 0);
        } else if (nwrite < 0) {
            break;
        }
        if (pdatalen == 0 && nwrite <= 0) break;
    }

    while (1) {
        memset(&pi, 0, sizeof(pi));
        uint64_t ts = get_ts_ns();
        ngtcp2_ssize nwrite = ngtcp2_conn_write_pkt(ctx->conn, path, &pi, pkt, sizeof(pkt), ts);
        if (nwrite <= 0) break;
        (void)send(fd, pkt, (size_t)nwrite, 0);
    }
}

int polardns_quic_client_doh3(
    const struct sockaddr *remote_addr,
    socklen_t remote_addrlen,
    const char *hostname,
    uint16_t port,
    const char *path_str,
    const char *user_agent,
    int insecure_skip_verify,
    const uint8_t *query,
    size_t query_len,
    uint8_t *resp_buf,
    size_t resp_buf_cap,
    size_t *out_resp_len,
    uint64_t timeout_ms,
    const volatile int *cancel_flag,
    int cancel_fd,
    uint32_t *out_rtt_ms
) {
    if (!remote_addr || !query || query_len < 12 || query_len > 4096 || !resp_buf || resp_buf_cap < 12 || !out_resp_len) {
        return -1;
    }
    uint64_t t0 = get_ts_ns();
    uint64_t deadline = t0 + timeout_ms * 1000000ULL;

    int domain = remote_addr->sa_family;
    int fd = socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    if (connect(fd, remote_addr, remote_addrlen) != 0) {
        close(fd);
        return -1;
    }

    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!ctx) {
        close(fd);
        return -1;
    }
    if (ngtcp2_crypto_wolfssl_configure_client_context(ctx) != 0) {
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }

    if (insecure_skip_verify) {
        wolfSSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        wolfSSL_CTX_set_default_verify_paths(ctx);
        wolfSSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }

    const unsigned char alpn[] = "\x02h3";
    wolfSSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1);

    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (!ssl) {
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    wolfSSL_set_connect_state(ssl);
    if (hostname && hostname[0]) {
        if (!is_ip_address(hostname)) {
            wolfSSL_set1_host(ssl, hostname);
            wolfSSL_UseSNI(ssl, 0, (void *)hostname, (unsigned short)strlen(hostname));
        } else {
            WOLFSSL_X509_VERIFY_PARAM *param = wolfSSL_get0_param(ssl);
            if (param) {
                wolfSSL_X509_VERIFY_PARAM_set1_ip_asc(param, hostname);
            }
        }
    }

    client_doh3_ctx_t doh3_ctx;
    memset(&doh3_ctx, 0, sizeof(doh3_ctx));
    doh3_ctx.ssl = ssl;
    doh3_ctx.conn_ref.get_conn = client_doh3_get_conn;
    doh3_ctx.conn_ref.user_data = &doh3_ctx;
    wolfSSL_set_app_data(ssl, &doh3_ctx.conn_ref);

    doh3_ctx.query = query;
    doh3_ctx.query_len = query_len;
    doh3_ctx.resp_buf = resp_buf;
    doh3_ctx.resp_cap = resp_buf_cap;

    ngtcp2_callbacks cb;
    polardns_ngtcp2_init_client_callbacks(
        &cb,
        client_doh3_recv_stream_data,
        client_doh3_acked_stream_data,
        client_doh3_stream_close,
        NULL,
        client_doh3_handshake_completed
    );

    ngtcp2_settings settings;
    polardns_ngtcp2_default_settings(&settings);

    ngtcp2_transport_params params;
    polardns_ngtcp2_default_transport_params(&params);
    params.initial_max_data = 1048576;
    params.initial_max_stream_data_bidi_local = 262144;
    params.initial_max_stream_data_bidi_remote = 262144;
    params.initial_max_stream_data_uni = 262144;
    params.initial_max_streams_bidi = 100;
    params.initial_max_streams_uni = 100;
    params.max_idle_timeout = timeout_ms * NGTCP2_MILLISECONDS;

    ngtcp2_cid dcid, scid;
    dcid.datalen = 16;
    scid.datalen = 16;
    wolfSSL_RAND_bytes(dcid.data, (int)dcid.datalen);
    wolfSSL_RAND_bytes(scid.data, (int)scid.datalen);

    struct sockaddr_storage local_sa;
    socklen_t local_salen = sizeof(local_sa);
    memset(&local_sa, 0, sizeof(local_sa));
    getsockname(fd, (struct sockaddr *)&local_sa, &local_salen);

    ngtcp2_path path;
    path.local.addr = (struct sockaddr *)&local_sa;
    path.local.addrlen = local_salen;
    path.remote.addr = (struct sockaddr *)remote_addr;
    path.remote.addrlen = remote_addrlen;

    int rv = polardns_ngtcp2_client_new(
        &doh3_ctx.conn,
        &dcid,
        &scid,
        &path,
        NGTCP2_PROTO_VER_V1,
        &cb,
        &settings,
        &params,
        &doh3_ctx
    );
    if (rv != 0) {
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(doh3_ctx.conn, ssl);

    nghttp3_callbacks h3_cb;
    memset(&h3_cb, 0, sizeof(h3_cb));
    h3_cb.recv_data = doh3_recv_data_cb;
    h3_cb.recv_header = doh3_recv_header_cb;
    h3_cb.deferred_consume = doh3_deferred_consume_cb;
    h3_cb.stop_sending = doh3_stop_sending_cb;
    h3_cb.reset_stream = doh3_reset_stream_cb;
    h3_cb.end_stream = doh3_end_stream_cb;

    nghttp3_settings h3_settings;
    polardns_nghttp3_default_settings(&h3_settings);

    rv = polardns_nghttp3_client_new(&doh3_ctx.h3, &h3_cb, &h3_settings, &doh3_ctx);
    if (rv != 0) {
        ngtcp2_conn_del(doh3_ctx.conn);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }

    char authority_buf[256];
    if (port == 443 || port == 0) {
        snprintf(authority_buf, sizeof(authority_buf), "%s", hostname ? hostname : "");
    } else {
        snprintf(authority_buf, sizeof(authority_buf), "%s:%u", hostname ? hostname : "", port);
    }

    const char *p = (path_str && path_str[0]) ? path_str : "/dns-query";
    const char *ua = (user_agent && user_agent[0]) ? user_agent : "PolarDNS/1.0";

    uint8_t *pkt_buf = (uint8_t *)malloc(65536);
    if (!pkt_buf) {
        nghttp3_conn_del(doh3_ctx.h3);
        ngtcp2_conn_del(doh3_ctx.conn);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(fd);
        return -1;
    }

    int result = -1;

    while (1) {
        if (cancel_flag && *cancel_flag) {
            result = -2;
            break;
        }
        uint64_t now = get_ts_ns();
        if (now >= deadline) {
            result = -1;
            break;
        }

        // ALPN check once handshake is done
        if (doh3_ctx.handshake_done && !doh3_ctx.alpn_checked) {
            doh3_ctx.alpn_checked = 1;
            const unsigned char *alpn_sel = NULL;
            unsigned int alpn_len = 0;
            wolfSSL_get0_alpn_selected(ssl, &alpn_sel, &alpn_len);
            int alpn_ok = 0;
            if (alpn_sel) {
                if (alpn_len == 2 && memcmp(alpn_sel, "h3", 2) == 0) {
                    alpn_ok = 1;
                } else if (alpn_len == 5 && (memcmp(alpn_sel, "h3-32", 5) == 0 ||
                                             memcmp(alpn_sel, "h3-31", 5) == 0 ||
                                             memcmp(alpn_sel, "h3-30", 5) == 0 ||
                                             memcmp(alpn_sel, "h3-29", 5) == 0)) {
                    alpn_ok = 1;
                }
            }
            if (!alpn_ok) {
                result = -1;
                break;
            }
        }

        if (doh3_ctx.handshake_done) {
            client_doh3_setup_streams(&doh3_ctx);
            client_doh3_submit_request(&doh3_ctx, authority_buf, p, ua);
        }

        client_doh3_write(fd, &doh3_ctx, &path);

        if (doh3_ctx.resp_overflow) {
            result = -1;
            break;
        }

        if (doh3_ctx.done) {
            if ((doh3_ctx.status_code == 200 || doh3_ctx.status_code == 0) &&
                doh3_ctx.resp_len >= 12 && doh3_ctx.resp_len <= resp_buf_cap) {
                *out_resp_len = doh3_ctx.resp_len;
                if (out_rtt_ms) {
                    *out_rtt_ms = (uint32_t)((get_ts_ns() - t0) / 1000000ULL);
                }
                result = 0;
            } else {
                result = -1;
            }
            break;
        }

        if (ngtcp2_conn_in_closing_period(doh3_ctx.conn) ||
            ngtcp2_conn_in_draining_period(doh3_ctx.conn)) {
            break;
        }

        now = get_ts_ns();
        uint64_t expiry = ngtcp2_conn_get_expiry(doh3_ctx.conn);
        if (expiry != UINT64_MAX && expiry <= now) {
            ngtcp2_conn_handle_expiry(doh3_ctx.conn, now);
            client_doh3_write(fd, &doh3_ctx, &path);
            now = get_ts_ns();
            expiry = ngtcp2_conn_get_expiry(doh3_ctx.conn);
        }

        uint64_t poll_timeout_ns = deadline > now ? (deadline - now) : 0;
        if (expiry != UINT64_MAX && expiry > now) {
            uint64_t to_expiry = expiry - now;
            if (to_expiry < poll_timeout_ns) {
                poll_timeout_ns = to_expiry;
            }
        }

        int poll_timeout_ms = (int)(poll_timeout_ns / 1000000ULL);
        if (poll_timeout_ms < 1) poll_timeout_ms = 1;
        if (poll_timeout_ms > 100) poll_timeout_ms = 100;

        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        nfds_t nfds = 1;
        if (cancel_fd >= 0) {
            pfds[1].fd = cancel_fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }

        int poll_res = poll(pfds, nfds, poll_timeout_ms);
        if (cancel_fd >= 0 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP))) {
            result = -2;
            break;
        }
        if (poll_res > 0 && (pfds[0].revents & POLLIN)) {
            while (1) {
                ssize_t nread = recv(fd, pkt_buf, 65536, 0);
                if (nread <= 0) break;
                ngtcp2_pkt_info pi;
                memset(&pi, 0, sizeof(pi));
                int read_rc = ngtcp2_conn_read_pkt(doh3_ctx.conn, &path, &pi, pkt_buf, (size_t)nread, get_ts_ns());
                if (read_rc != 0) break;
            }
        } else if (poll_res < 0 && errno != EINTR) {
            break;
        }
    }

    send_conn_close(fd, doh3_ctx.conn, &path, NULL, 0, 0, (result == 0) ? 0x0100 : 0x0103, 1);

    free(pkt_buf);
    nghttp3_conn_del(doh3_ctx.h3);
    ngtcp2_conn_del(doh3_ctx.conn);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    close(fd);

    return result;
}

// --------------------------------------------------------------------------------
// Server Helper Routines
// --------------------------------------------------------------------------------

static int server_alpn_select_doq_cb(
    WOLFSSL *ssl,
    const unsigned char **out,
    unsigned char *outlen,
    const unsigned char *in,
    unsigned int inlen,
    void *arg
) {
    (void)ssl; (void)arg;
    unsigned int i = 0;
    while (i < inlen) {
        unsigned char len = in[i];
        if (i + 1 + len > inlen) break;
        if (len == 3 && memcmp(in + i + 1, "doq", 3) == 0) {
            *out = in + i + 1;
            *outlen = len;
            return SSL_TLSEXT_ERR_OK;
        }
        i += 1 + len;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int server_alpn_select_doh3_cb(
    WOLFSSL *ssl,
    const unsigned char **out,
    unsigned char *outlen,
    const unsigned char *in,
    unsigned int inlen,
    void *arg
) {
    (void)ssl; (void)arg;
    const unsigned char *fallback = NULL;
    unsigned char fallback_len = 0;
    const char *drafts[] = { "h3-32", "h3-31", "h3-30", "h3-29" };

    unsigned int i = 0;
    while (i < inlen) {
        unsigned char len = in[i];
        if (i + 1 + len > inlen) break;
        if (len == 2 && memcmp(in + i + 1, "h3", 2) == 0) {
            *out = in + i + 1;
            *outlen = len;
            return SSL_TLSEXT_ERR_OK;
        }
        for (int d = 0; d < 4; d++) {
            if (len == 5 && memcmp(in + i + 1, drafts[d], 5) == 0 && fallback == NULL) {
                fallback = in + i + 1;
                fallback_len = len;
            }
        }
        i += 1 + len;
    }
    if (fallback) {
        *out = fallback;
        *outlen = fallback_len;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

WOLFSSL_CTX *polardns_quic_server_ctx_new(
    int is_doh3,
    void *user_arg,
    CallbackSniRecv sni_cb
) {
    const WOLFSSL_METHOD *meth = wolfTLSv1_3_server_method();
    if (!meth) return NULL;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new((WOLFSSL_METHOD *)meth);
    if (!ctx) return NULL;

    if (ngtcp2_crypto_wolfssl_configure_server_context(ctx) != 0) {
        wolfSSL_CTX_free(ctx);
        return NULL;
    }

    if (is_doh3) {
        wolfSSL_CTX_set_alpn_select_cb(ctx, server_alpn_select_doh3_cb, NULL);
    } else {
        wolfSSL_CTX_set_alpn_select_cb(ctx, server_alpn_select_doq_cb, NULL);
    }

    if (sni_cb) {
        wolfSSL_CTX_set_servername_callback(ctx, sni_cb);
        if (user_arg) {
            wolfSSL_CTX_set_servername_arg(ctx, user_arg);
        }
    }

    return ctx;
}

int polardns_quic_server_load_cert(
    WOLFSSL_CTX *ctx,
    const char *cert_file,
    const char *key_file
) {
    if (!ctx || !cert_file || !key_file) return -1;
    if (wolfSSL_CTX_use_certificate_chain_file(ctx, cert_file) != WOLFSSL_SUCCESS) {
        return -1;
    }
    if (wolfSSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        return -1;
    }
    if (wolfSSL_CTX_check_private_key(ctx) != WOLFSSL_SUCCESS) {
        return -1;
    }
    return 0;
}

void polardns_quic_server_set_sni_arg(
    WOLFSSL_CTX *ctx,
    void *user_arg
) {
    if (ctx && user_arg) {
        wolfSSL_CTX_set_servername_arg(ctx, user_arg);
    }
}

// --------------------------------------------------------------------------------
// QUIC Server Connection Manager Implementation
// --------------------------------------------------------------------------------

typedef struct server_stream {
    int64_t stream_id;
    uint8_t req_buf[8192];
    size_t req_len;
    int dispatched;

    uint8_t *resp_buf;
    size_t resp_len;
    size_t resp_off;
    int resp_ready;

    struct server_stream *next;
} server_stream_t;

struct server_conn_state {
    uint64_t id;
    struct polardns_quic_server *server;
    ngtcp2_conn *conn;
    WOLFSSL *ssl;
    ngtcp2_crypto_conn_ref conn_ref;
    nghttp3_conn *h3conn;
    ngtcp2_cid scids[SERVER_MAX_SCIDS];
    size_t num_scids;
    ngtcp2_cid odcid;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addrlen;
    uint64_t last_activity_ts;
    int handshake_done;
    int streams_opened;
    int64_t ctrl_stream_id;
    int64_t qenc_stream_id;
    int64_t qdec_stream_id;

    server_stream_t *streams;
    struct server_conn_state *next;
};

struct polardns_quic_server {
    int fd;
    int is_doh3;
    WOLFSSL_CTX *default_ctx;
    uint64_t idle_timeout_ns;
    polardns_quic_server_query_cb query_cb;
    void *user_data;
    uint64_t next_conn_id;

    ngtcp2_callbacks callbacks;
    nghttp3_callbacks h3callbacks;

    server_conn_state_t *conns;
};

static int server_get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                           uint8_t *token, size_t cidlen, void *user_data) {
    (void)conn;
    if (wolfSSL_RAND_bytes(cid->data, (int)cidlen) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    if (token) {
        if (wolfSSL_RAND_bytes(token, 16) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (user_data) {
        server_conn_state_t *cs = (server_conn_state_t *)user_data;
        if (cs->num_scids < SERVER_MAX_SCIDS) {
            cs->scids[cs->num_scids++] = *cid;
        }
    }
    return 0;
}

static server_stream_t *server_find_stream(server_conn_state_t *cs, int64_t stream_id) {
    server_stream_t *st = cs->streams;
    while (st) {
        if (st->stream_id == stream_id) return st;
        st = st->next;
    }
    return NULL;
}

static server_stream_t *server_find_or_create_stream(server_conn_state_t *cs, int64_t stream_id) {
    server_stream_t *st = server_find_stream(cs, stream_id);
    if (st) return st;
    st = (server_stream_t *)calloc(1, sizeof(server_stream_t));
    if (!st) return NULL;
    st->stream_id = stream_id;
    st->next = cs->streams;
    cs->streams = st;
    return st;
}

static void server_remove_stream(server_conn_state_t *cs, int64_t stream_id) {
    server_stream_t **pst = &cs->streams;
    while (*pst) {
        server_stream_t *st = *pst;
        if (st->stream_id == stream_id) {
            *pst = st->next;
            if (cs->h3conn) {
                nghttp3_conn_set_stream_user_data(cs->h3conn, stream_id, NULL);
            }
            if (st->resp_buf) free(st->resp_buf);
            free(st);
            return;
        }
        pst = &st->next;
    }
}

static server_conn_state_t *server_find_conn_by_id(polardns_quic_server_t *server, uint64_t conn_id) {
    server_conn_state_t *cs = server->conns;
    while (cs) {
        if (cs->id == conn_id) return cs;
        cs = cs->next;
    }
    return NULL;
}

static void server_free_conn(server_conn_state_t *cs) {
    if (!cs) return;
    server_stream_t *st = cs->streams;
    while (st) {
        server_stream_t *next = st->next;
        if (st->resp_buf) free(st->resp_buf);
        free(st);
        st = next;
    }
    cs->streams = NULL;
    if (cs->h3conn) {
        nghttp3_conn_del(cs->h3conn);
        cs->h3conn = NULL;
    }
    if (cs->conn) {
        ngtcp2_conn_del(cs->conn);
        cs->conn = NULL;
    }
    if (cs->ssl) {
        wolfSSL_free(cs->ssl);
        cs->ssl = NULL;
    }
    free(cs);
}

static void server_init_path(
    ngtcp2_path *path,
    int fd,
    const struct sockaddr *remote_addr,
    socklen_t remote_addrlen,
    struct sockaddr_storage *local_sa
) {
    socklen_t local_salen = sizeof(*local_sa);
    memset(local_sa, 0, sizeof(*local_sa));
    if (getsockname(fd, (struct sockaddr *)local_sa, &local_salen) != 0) {
        memset(local_sa, 0, sizeof(*local_sa));
        local_sa->ss_family = remote_addr->sa_family;
        local_salen = remote_addrlen;
    }

    path->local.addr = (struct sockaddr *)local_sa;
    path->local.addrlen = local_salen;

    path->remote.addr = (struct sockaddr *)remote_addr;
    path->remote.addrlen = remote_addrlen;

    path->user_data = NULL;
}

static ngtcp2_conn *server_get_conn(ngtcp2_crypto_conn_ref *ref) {
    server_conn_state_t *cs = (server_conn_state_t *)ref->user_data;
    return cs->conn;
}

static int server_recv_stream_data(
    ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t offset, const uint8_t *data, size_t datalen,
    void *user_data, void *stream_user_data) {
    (void)offset; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    polardns_quic_server_t *server = cs->server;

    if (server->is_doh3) {
        if (cs->h3conn) {
            int fin = (flags & NGTCP2_WRITE_STREAM_FLAG_FIN) ? 1 : 0;
            nghttp3_ssize nconsumed = nghttp3_conn_read_stream(cs->h3conn, stream_id, data, datalen, fin);
            if (nconsumed < 0) {
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (size_t)nconsumed);
            ngtcp2_conn_extend_max_offset(conn, (size_t)nconsumed);
        }
        return 0;
    }

    server_stream_t *st = server_find_or_create_stream(cs, stream_id);
    if (!st) return 0;

    if (datalen > 0) {
        if (st->req_len + datalen <= sizeof(st->req_buf)) {
            memcpy(st->req_buf + st->req_len, data, datalen);
            st->req_len += datalen;
        }
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(conn, datalen);
    }

    if (!st->dispatched && st->req_len >= 2) {
        uint16_t qlen = ((uint16_t)st->req_buf[0] << 8) | st->req_buf[1];
        if (qlen >= 12 && st->req_len >= (size_t)(2 + qlen)) {
            st->dispatched = 1;
            server->query_cb(
                cs->id,
                stream_id,
                st->req_buf + 2,
                qlen,
                (struct sockaddr *)&cs->peer_addr,
                cs->peer_addrlen,
                server->user_data
            );
        }
    }
    return 0;
}

static int server_acked_stream_data_offset(
    ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
    uint64_t datalen, void *user_data, void *stream_user_data) {
    (void)conn; (void)offset; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    if (cs->server->is_doh3 && cs->h3conn) {
        nghttp3_conn_add_ack_offset(cs->h3conn, stream_id, (size_t)datalen);
    }
    return 0;
}

static int server_stream_close(
    ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)flags; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    if (cs->server->is_doh3 && cs->h3conn) {
        nghttp3_conn_close_stream(cs->h3conn, stream_id, app_error_code);
    }
    server_remove_stream(cs, stream_id);
    return 0;
}

static void server_setup_h3_streams(server_conn_state_t *cs) {
    if (cs->streams_opened) return;
    if (ngtcp2_conn_open_uni_stream(cs->conn, &cs->ctrl_stream_id, NULL) == 0 &&
        ngtcp2_conn_open_uni_stream(cs->conn, &cs->qenc_stream_id, NULL) == 0 &&
        ngtcp2_conn_open_uni_stream(cs->conn, &cs->qdec_stream_id, NULL) == 0) {
        nghttp3_conn_bind_control_stream(cs->h3conn, cs->ctrl_stream_id);
        nghttp3_conn_bind_qpack_streams(cs->h3conn, cs->qenc_stream_id, cs->qdec_stream_id);
        cs->streams_opened = 1;
    }
}

static int server_handshake_completed(ngtcp2_conn *conn, void *user_data) {
    (void)conn;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    cs->handshake_done = 1;
    if (cs->server->is_doh3) {
        server_setup_h3_streams(cs);
    }
    return 0;
}

static int server_h3_recv_data(
    nghttp3_conn *conn, int64_t stream_id,
    const uint8_t *data, size_t datalen,
    void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    server_stream_t *st = server_find_or_create_stream(cs, stream_id);
    if (!st) return 0;
    if (datalen > 0) {
        if (st->req_len + datalen <= sizeof(st->req_buf)) {
            memcpy(st->req_buf + st->req_len, data, datalen);
            st->req_len += datalen;
        }
        ngtcp2_conn_extend_max_stream_offset(cs->conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(cs->conn, datalen);
    }
    return 0;
}

static int server_h3_deferred_consume(
    nghttp3_conn *conn, int64_t stream_id,
    size_t consumed, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    ngtcp2_conn_extend_max_stream_offset(cs->conn, stream_id, consumed);
    ngtcp2_conn_extend_max_offset(cs->conn, consumed);
    return 0;
}

static int server_h3_stop_sending(
    nghttp3_conn *conn, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    ngtcp2_conn_shutdown_stream_read(cs->conn, 0, stream_id, app_error_code);
    return 0;
}

static int server_h3_reset_stream(
    nghttp3_conn *conn, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    ngtcp2_conn_shutdown_stream_write(cs->conn, 0, stream_id, app_error_code);
    return 0;
}

static int server_h3_end_stream(
    nghttp3_conn *conn, int64_t stream_id,
    void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    server_stream_t *st = server_find_or_create_stream(cs, stream_id);
    if (!st || st->dispatched) return 0;
    if (st->req_len >= 12) {
        st->dispatched = 1;
        cs->server->query_cb(
            cs->id,
            stream_id,
            st->req_buf,
            st->req_len,
            (struct sockaddr *)&cs->peer_addr,
            cs->peer_addrlen,
            cs->server->user_data
        );
    }
    return 0;
}

static nghttp3_ssize server_h3_read_data(
    nghttp3_conn *conn, int64_t stream_id,
    nghttp3_vec *vec, size_t veccnt,
    uint32_t *pflags, void *user_data, void *stream_user_data) {
    (void)conn; (void)user_data;
    if (veccnt == 0) return 0;
    server_stream_t *st = (server_stream_t *)stream_user_data;
    if (!st && user_data) {
        server_conn_state_t *cs = (server_conn_state_t *)user_data;
        st = server_find_stream(cs, stream_id);
    }
    if (!st || !st->resp_ready || !st->resp_buf) return 0;
    size_t rem = st->resp_len - st->resp_off;
    vec[0].base = st->resp_buf + st->resp_off;
    vec[0].len = rem;
    st->resp_off += rem;
    *pflags = NGHTTP3_DATA_FLAG_EOF;
    return (nghttp3_ssize)rem;
}

static void server_conn_write(polardns_quic_server_t *server, server_conn_state_t *cs) {
    ngtcp2_pkt_info pi;
    uint8_t pkt[1452];
    struct sockaddr_storage local_sa;
    ngtcp2_path path;
    server_init_path(&path, server->fd, (struct sockaddr *)&cs->peer_addr, cs->peer_addrlen, &local_sa);

    if (server->is_doh3 && !cs->streams_opened && (cs->handshake_done || ngtcp2_conn_get_handshake_completed(cs->conn))) {
        server_setup_h3_streams(cs);
    }

    if (server->is_doh3 && cs->streams_opened) {
        while (1) {
            int64_t stream_id = -1;
            int fin = 0;
            nghttp3_vec svec[16];
            nghttp3_ssize sveccnt = nghttp3_conn_writev_stream(cs->h3conn, &stream_id, &fin, svec, 16);
            if (sveccnt <= 0) break;

            ngtcp2_vec tvec[16];
            for (int i = 0; i < (int)sveccnt; i++) {
                tvec[i].base = svec[i].base;
                tvec[i].len = svec[i].len;
            }
            ngtcp2_ssize pdatalen = 0;
            uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
            uint64_t ts = get_ts_ns();
            memset(&pi, 0, sizeof(pi));
            ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
                cs->conn, &path, &pi, pkt, sizeof(pkt), &pdatalen,
                flags, stream_id, tvec, (size_t)sveccnt, ts);
            if (pdatalen > 0) {
                nghttp3_conn_add_write_offset(cs->h3conn, stream_id, (size_t)pdatalen);
            }
            if (nwrite > 0) {
                (void)sendto(server->fd, pkt, (size_t)nwrite, 0, (struct sockaddr *)&cs->peer_addr, cs->peer_addrlen);
            } else if (nwrite < 0) {
                break;
            }
            if (pdatalen == 0 && nwrite <= 0) break;
        }
    } else if (!server->is_doh3) {
        server_stream_t *st = cs->streams;
        while (st) {
            while (st->resp_ready && st->resp_buf && st->resp_off < st->resp_len) {
                ngtcp2_vec vec;
                vec.base = st->resp_buf + st->resp_off;
                vec.len = st->resp_len - st->resp_off;
                ngtcp2_ssize pdatalen = 0;
                uint64_t ts = get_ts_ns();
                memset(&pi, 0, sizeof(pi));
                ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
                    cs->conn, &path, &pi, pkt, sizeof(pkt), &pdatalen,
                    NGTCP2_WRITE_STREAM_FLAG_FIN, st->stream_id,
                    &vec, 1, ts);
                if (pdatalen > 0) {
                    st->resp_off += (size_t)pdatalen;
                }
                if (nwrite > 0) {
                    (void)sendto(server->fd, pkt, (size_t)nwrite, 0, (struct sockaddr *)&cs->peer_addr, cs->peer_addrlen);
                } else if (nwrite < 0) {
                    break;
                }
                if (pdatalen == 0 && nwrite <= 0) break;
            }
            st = st->next;
        }
    }

    while (1) {
        memset(&pi, 0, sizeof(pi));
        uint64_t ts = get_ts_ns();
        ngtcp2_ssize nwrite = ngtcp2_conn_write_pkt(cs->conn, &path, &pi, pkt, sizeof(pkt), ts);
        if (nwrite <= 0) break;
        (void)sendto(server->fd, pkt, (size_t)nwrite, 0, (struct sockaddr *)&cs->peer_addr, cs->peer_addrlen);
    }
}

static server_conn_state_t *server_create_conn(
    polardns_quic_server_t *server,
    const ngtcp2_pkt_hd *hd,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen
) {
    server_conn_state_t *cs = (server_conn_state_t *)calloc(1, sizeof(server_conn_state_t));
    if (!cs) return NULL;
    cs->id = ++server->next_conn_id;
    cs->server = server;
    memcpy(&cs->peer_addr, peer_addr, peer_addrlen);
    cs->peer_addrlen = peer_addrlen;
    cs->odcid = hd->dcid;

    cs->scids[0].datalen = 8;
    wolfSSL_RAND_bytes(cs->scids[0].data, 8);
    cs->num_scids = 1;

    cs->ssl = wolfSSL_new(server->default_ctx);
    if (!cs->ssl) {
        free(cs);
        return NULL;
    }
    wolfSSL_set_accept_state(cs->ssl);
    wolfSSL_set_app_data(cs->ssl, &cs->conn_ref);
    cs->conn_ref.get_conn = server_get_conn;
    cs->conn_ref.user_data = cs;

    ngtcp2_settings settings;
    polardns_ngtcp2_default_settings(&settings);
    settings.initial_ts = get_ts_ns();

    ngtcp2_transport_params params;
    polardns_ngtcp2_default_transport_params(&params);
    params.initial_max_stream_data_bidi_local = 262144;
    params.initial_max_stream_data_bidi_remote = 262144;
    params.initial_max_stream_data_uni = 262144;
    params.initial_max_data = 1048576;
    params.initial_max_streams_bidi = 100;
    params.initial_max_streams_uni = 100;
    params.max_idle_timeout = server->idle_timeout_ns;
    params.original_dcid = hd->dcid;
    params.original_dcid_present = 1;

    struct sockaddr_storage local_sa;
    ngtcp2_path path;
    server_init_path(&path, server->fd, peer_addr, peer_addrlen, &local_sa);

    int rv = polardns_ngtcp2_server_new(
        &cs->conn,
        &hd->scid,
        &cs->scids[0],
        &path,
        hd->version,
        &server->callbacks,
        &settings,
        &params,
        cs
    );
    if (rv != 0) {
        wolfSSL_free(cs->ssl);
        free(cs);
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(cs->conn, cs->ssl);

    if (server->is_doh3) {
        nghttp3_settings h3settings;
        polardns_nghttp3_default_settings(&h3settings);
        rv = polardns_nghttp3_server_new(&cs->h3conn, &server->h3callbacks, &h3settings, cs);
        if (rv != 0) {
            ngtcp2_conn_del(cs->conn);
            wolfSSL_free(cs->ssl);
            free(cs);
            return NULL;
        }
    }

    cs->last_activity_ts = get_ts_ns();
    cs->next = server->conns;
    server->conns = cs;
    return cs;
}

polardns_quic_server_t *polardns_quic_server_new(
    int fd,
    int is_doh3,
    WOLFSSL_CTX *default_ctx,
    uint32_t idle_timeout_ms,
    polardns_quic_server_query_cb query_cb,
    void *user_data
) {
    polardns_quic_server_t *s = (polardns_quic_server_t *)calloc(1, sizeof(polardns_quic_server_t));
    if (!s) return NULL;
    s->fd = fd;
    s->is_doh3 = is_doh3;
    s->default_ctx = default_ctx;
    s->idle_timeout_ns = (uint64_t)idle_timeout_ms * 1000000ULL;
    if (s->idle_timeout_ns == 0) s->idle_timeout_ns = 30000000000ULL;
    s->query_cb = query_cb;
    s->user_data = user_data;

    polardns_ngtcp2_init_server_callbacks(
        &s->callbacks,
        server_recv_stream_data,
        server_acked_stream_data_offset,
        server_stream_close,
        NULL,
        server_handshake_completed
    );

    if (is_doh3) {
        memset(&s->h3callbacks, 0, sizeof(s->h3callbacks));
        s->h3callbacks.recv_data = server_h3_recv_data;
        s->h3callbacks.deferred_consume = server_h3_deferred_consume;
        s->h3callbacks.stop_sending = server_h3_stop_sending;
        s->h3callbacks.reset_stream = server_h3_reset_stream;
        s->h3callbacks.end_stream = server_h3_end_stream;
    }

    return s;
}

void polardns_quic_server_free(polardns_quic_server_t *server) {
    if (!server) return;
    server_conn_state_t *cs = server->conns;
    while (cs) {
        server_conn_state_t *next = cs->next;
        server_free_conn(cs);
        cs = next;
    }
    server->conns = NULL;
    free(server);
}

int polardns_quic_server_process_datagram(
    polardns_quic_server_t *server,
    const uint8_t *data,
    size_t datalen,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen
) {
    if (!server || !data || datalen == 0 || !peer_addr) return -1;

    ngtcp2_version_cid vc;
    memset(&vc, 0, sizeof(vc));
    int rv = ngtcp2_pkt_decode_version_cid(&vc, data, datalen, 8);

    server_conn_state_t *cs = server->conns;
    server_conn_state_t *matched = NULL;

    if (rv == 0 && vc.dcidlen > 0) {
        while (cs) {
            int match = 0;
            for (size_t i = 0; i < cs->num_scids; i++) {
                if (vc.dcidlen == cs->scids[i].datalen &&
                    memcmp(vc.dcid, cs->scids[i].data, vc.dcidlen) == 0) {
                    match = 1;
                    break;
                }
            }
            if (!match && vc.dcidlen == cs->odcid.datalen &&
                memcmp(vc.dcid, cs->odcid.data, vc.dcidlen) == 0) {
                match = 1;
            }
            if (match) {
                matched = cs;
                break;
            }
            cs = cs->next;
        }
    }

    if (!matched) {
        ngtcp2_pkt_hd hd;
        rv = ngtcp2_accept(&hd, data, datalen);
        if (rv == 0) {
            matched = server_create_conn(server, &hd, peer_addr, peer_addrlen);
        }
    }

    if (!matched) {
        return -1;
    }

    memcpy(&matched->peer_addr, peer_addr, peer_addrlen);
    matched->peer_addrlen = peer_addrlen;

    struct sockaddr_storage local_sa;
    ngtcp2_path path;
    server_init_path(&path, server->fd, peer_addr, peer_addrlen, &local_sa);

    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    uint64_t now = get_ts_ns();

    int read_rc = ngtcp2_conn_read_pkt(matched->conn, &path, &pi, data, datalen, now);
    matched->last_activity_ts = now;

    if (read_rc != 0 && read_rc != NGTCP2_ERR_DRAINING) {
        if (!ngtcp2_conn_in_closing_period(matched->conn) &&
            !ngtcp2_conn_in_draining_period(matched->conn)) {
            ngtcp2_ccerr ccerr;
            ngtcp2_ccerr_set_liberr(&ccerr, read_rc, NULL, 0);
            uint8_t close_pkt[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
            ngtcp2_pkt_info cpi;
            memset(&cpi, 0, sizeof(cpi));
            ngtcp2_ssize nwrite = ngtcp2_conn_write_connection_close(
                matched->conn, &path, &cpi, close_pkt, sizeof(close_pkt), &ccerr, now);
            if (nwrite > 0) {
                (void)sendto(server->fd, close_pkt, (size_t)nwrite, 0,
                             (struct sockaddr *)&matched->peer_addr, matched->peer_addrlen);
            }
        }
    } else if (!ngtcp2_conn_in_draining_period(matched->conn)) {
        server_conn_write(server, matched);
    }
    return read_rc;
}

int polardns_quic_server_send_response(
    polardns_quic_server_t *server,
    uint64_t conn_id,
    int64_t stream_id,
    const uint8_t *resp,
    size_t resp_len
) {
    if (!server || !resp || resp_len == 0) return -1;
    server_conn_state_t *cs = server_find_conn_by_id(server, conn_id);
    if (!cs) return -1;
    server_stream_t *st = server_find_or_create_stream(cs, stream_id);
    if (!st) return -1;

    if (st->resp_buf) {
        free(st->resp_buf);
        st->resp_buf = NULL;
    }

    if (server->is_doh3) {
        st->resp_buf = (uint8_t *)malloc(resp_len);
        if (!st->resp_buf) return -1;
        memcpy(st->resp_buf, resp, resp_len);
        st->resp_len = resp_len;
        st->resp_off = 0;
        st->resp_ready = 1;

        char clen_buf[32];
        snprintf(clen_buf, sizeof(clen_buf), "%zu", resp_len);

        nghttp3_nv nva[3];
        nva[0].name = (uint8_t *)":status";
        nva[0].namelen = 7;
        nva[0].value = (uint8_t *)"200";
        nva[0].valuelen = 3;
        nva[0].flags = NGHTTP3_NV_FLAG_NONE;

        nva[1].name = (uint8_t *)"content-type";
        nva[1].namelen = 12;
        nva[1].value = (uint8_t *)"application/dns-message";
        nva[1].valuelen = 23;
        nva[1].flags = NGHTTP3_NV_FLAG_NONE;

        nva[2].name = (uint8_t *)"content-length";
        nva[2].namelen = 14;
        nva[2].value = (uint8_t *)clen_buf;
        nva[2].valuelen = strlen(clen_buf);
        nva[2].flags = NGHTTP3_NV_FLAG_NONE;

        nghttp3_data_reader dr;
        dr.read_data = server_h3_read_data;

        nghttp3_conn_set_stream_user_data(cs->h3conn, stream_id, st);
        int rv = nghttp3_conn_submit_response(cs->h3conn, stream_id, nva, 3, &dr);
        if (rv != 0) {
            return -1;
        }
    } else {
        st->resp_buf = (uint8_t *)malloc(2 + resp_len);
        if (!st->resp_buf) return -1;
        st->resp_buf[0] = (uint8_t)((resp_len >> 8) & 0xFF);
        st->resp_buf[1] = (uint8_t)(resp_len & 0xFF);
        memcpy(st->resp_buf + 2, resp, resp_len);
        st->resp_len = 2 + resp_len;
        st->resp_off = 0;
        st->resp_ready = 1;
    }

    server_conn_write(server, cs);
    return 0;
}

int polardns_quic_server_drive(
    polardns_quic_server_t *server,
    int *out_timeout_ms
) {
    if (!server) return -1;
    if (!server->conns) {
        if (out_timeout_ms) *out_timeout_ms = 1000;
        return 0;
    }
    uint64_t now = get_ts_ns();
    uint64_t min_timeout_ns = 1000000000ULL;

    server_conn_state_t **pcs = &server->conns;
    while (*pcs) {
        server_conn_state_t *cs = *pcs;

        if (now >= cs->last_activity_ts && (now - cs->last_activity_ts >= server->idle_timeout_ns)) {
            *pcs = cs->next;
            server_free_conn(cs);
            continue;
        } else {
            uint64_t idle_rem = server->idle_timeout_ns - (now - cs->last_activity_ts);
            if (idle_rem < min_timeout_ns) {
                min_timeout_ns = idle_rem;
            }
        }

        if (ngtcp2_conn_in_closing_period(cs->conn) ||
            ngtcp2_conn_in_draining_period(cs->conn)) {
            uint64_t expiry = ngtcp2_conn_get_expiry(cs->conn);
            if (expiry <= now) {
                *pcs = cs->next;
                server_free_conn(cs);
                continue;
            } else if (expiry != UINT64_MAX) {
                uint64_t diff = expiry - now;
                if (diff < min_timeout_ns) {
                    min_timeout_ns = diff;
                }
            }
            pcs = &cs->next;
            continue;
        }

        now = get_ts_ns();
        uint64_t expiry = ngtcp2_conn_get_expiry(cs->conn);
        if (expiry != UINT64_MAX) {
            if (expiry <= now) {
                ngtcp2_conn_handle_expiry(cs->conn, now);
                server_conn_write(server, cs);
                now = get_ts_ns();
                expiry = ngtcp2_conn_get_expiry(cs->conn);
            }
            if (expiry != UINT64_MAX && expiry > now) {
                uint64_t diff = expiry - now;
                if (diff < min_timeout_ns) {
                    min_timeout_ns = diff;
                }
            }
        }

        pcs = &cs->next;
    }

    int t_ms = (int)(min_timeout_ns / 1000000ULL);
    if (t_ms < 5) t_ms = 5;
    if (t_ms > 1000) t_ms = 1000;
    if (out_timeout_ms) *out_timeout_ms = t_ms;
    return 0;
}
