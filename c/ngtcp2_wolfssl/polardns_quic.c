#ifndef _WIN32
#define _POSIX_C_SOURCE 200112L
#endif
#include "polardns_quic.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#else
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

#define SERVER_MAX_SCIDS 8
#define SERVER_DEFAULT_MAX_CONNS 1024
#define SERVER_MAX_STREAMS_PER_CONN 64
#define CLIENT_PKT_BUF_SIZE 4096
#define QUIC_MAX_WRITE_PKTS_PER_CALL 128
#define QUIC_MAX_RECV_PKTS_PER_BATCH 64
#define QUIC_CLIENT_POLL_MIN_MS 1ULL
#define QUIC_CLIENT_POLL_MAX_MS_POSIX 1000ULL
#define QUIC_CLIENT_POLL_MAX_MS_WIN_CANCEL 50ULL
#define QUIC_SERVER_DRIVE_MIN_TIMEOUT_MS 5
#define QUIC_SERVER_DRIVE_MAX_TIMEOUT_MS 1000
#define QUIC_SERVER_DEFAULT_IDLE_TIMEOUT_NS 30000000000ULL
#define QUIC_DOQ_STACK_REQ_CAP 514
#define QUIC_MIN_DNS_MSG_LEN 12
#define QUIC_MAX_DNS_QUERY_LEN 4096
#define QUIC_MAX_DNS_RESP_LEN 65535
#define QUIC_UDP_TX_PKT_BUF_SIZE 1452
#define QUIC_SERVER_INIT_MAX_STREAM_DATA 262144
#define QUIC_SERVER_INIT_MAX_DATA 1048576
#define QUIC_SERVER_INIT_MAX_STREAMS_BIDI 100
#define QUIC_SERVER_INIT_MAX_STREAMS_UNI 100
#define QUIC_SERVER_DEFAULT_MAX_HEADER_LIST_SIZE 8192
#define QUIC_SERVER_HANDSHAKE_TIMEOUT_NS 5000000000ULL
#define QUIC_SERVER_DRIVE_DEFAULT_MIN_NS 1000000000ULL

static void pdns_ensure_wolfssl_init(void) {
    static volatile int state = 0; /* 0 = uninit, 1 = initing, 2 = ready */
#if defined(__GNUC__) || defined(__clang__)
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) == 2) return;
    int expected = 0;
    if (__atomic_compare_exchange_n(&state, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        wolfSSL_Init();
        __atomic_store_n(&state, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != 2) {
#ifdef _WIN32
            SwitchToThread();
#else
            struct timespec ts = { 0, 100000 }; /* 100us */
            nanosleep(&ts, NULL);
#endif
        }
    }
#else
    if (state == 0) {
        wolfSSL_Init();
        state = 2;
    }
#endif
}

static uint64_t get_ts_ns(void) {
#ifdef _WIN32
    static volatile LONGLONG freq_val = 0;
    LONGLONG f = freq_val;
    if (f == 0) {
        LARGE_INTEGER tmp;
        if (QueryPerformanceFrequency(&tmp) && tmp.QuadPart > 0) {
            freq_val = tmp.QuadPart;
            f = tmp.QuadPart;
        }
    }
    if (f <= 0) return 0;
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    uint64_t secs = (uint64_t)(counter.QuadPart / f);
    uint64_t rem = (uint64_t)(counter.QuadPart % f);
    return secs * 1000000000ULL + (rem * 1000000000ULL) / (uint64_t)f;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static void pdns_close_sock(intptr_t fd) {
    if (fd < 0) return;
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close((int)fd);
#endif
}

static intptr_t pdns_socket_udp_nonblock(int domain) {
#ifdef _WIN32
    SOCKET s = socket(domain, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) return -1;
    u_long nb = 1;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) {
        closesocket(s);
        return -1;
    }
    return (intptr_t)s;
#else
    int fd = socket(domain, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        pdns_close_sock(fd);
        return -1;
    }
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) {
        (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
    }
    return (intptr_t)fd;
#endif
}

static int pdns_send(intptr_t fd, const uint8_t *buf, size_t len) {
#ifdef _WIN32
    return send((SOCKET)fd, (const char *)buf, (int)len, 0);
#else
    return (int)send((int)fd, buf, len, 0);
#endif
}

static int pdns_sendto(intptr_t fd, const uint8_t *buf, size_t len, const struct sockaddr *addr, socklen_t addrlen) {
#ifdef _WIN32
    return sendto((SOCKET)fd, (const char *)buf, (int)len, 0, addr, addrlen);
#else
    return (int)sendto((int)fd, buf, len, 0, addr, addrlen);
#endif
}

static int pdns_recv(intptr_t fd, uint8_t *buf, size_t len) {
#ifdef _WIN32
    return recv((SOCKET)fd, (char *)buf, (int)len, 0);
#else
    return (int)recv((int)fd, buf, len, 0);
#endif
}

static int pdns_connect(intptr_t fd, const struct sockaddr *addr, socklen_t addrlen) {
#ifdef _WIN32
    return connect((SOCKET)fd, addr, (int)addrlen);
#else
    return connect((int)fd, addr, addrlen);
#endif
}

static int pdns_getsockname(intptr_t fd, struct sockaddr *addr, socklen_t *addrlen) {
#ifdef _WIN32
    int len = (int)(*addrlen);
    int rc = getsockname((SOCKET)fd, addr, &len);
    if (rc == 0) *addrlen = (socklen_t)len;
    return rc;
#else
    return getsockname((int)fd, addr, addrlen);
#endif
}

static int pdns_poll_client(intptr_t fd, int cancel_fd, int timeout_ms, int *out_cancelled, int *out_readable) {
    *out_cancelled = 0;
    *out_readable = 0;
#ifdef _WIN32
    (void)cancel_fd; /* On Windows cancel_flag atomic is polled instead of synthetic FD */
    WSAPOLLFD pfd;
    pfd.fd = (SOCKET)fd;
    pfd.events = POLLRDNORM;
    pfd.revents = 0;
    int rc = WSAPoll(&pfd, 1, timeout_ms);
    if (rc > 0 && (pfd.revents & (POLLRDNORM | POLLIN))) {
        *out_readable = 1;
    } else if (rc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        return -1;
    }
    return rc;
#else
    struct pollfd pfds[2];
    pfds[0].fd = (int)fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    nfds_t nfds = 1;
    if (cancel_fd >= 0) {
        pfds[1].fd = cancel_fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        nfds = 2;
    }
    int rc = poll(pfds, nfds, timeout_ms);
    if (cancel_fd >= 0 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) {
        *out_cancelled = 1;
    }
    if (rc > 0 && (pfds[0].revents & POLLIN)) {
        *out_readable = 1;
    } else if (rc > 0 && (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
        return -1;
    }
    if (rc < 0 && errno == EINTR) return 0;
    return rc;
#endif
}

static int pdns_load_default_ca(WOLFSSL_CTX *ctx) {
    int win_ok = 0;
#ifdef _WIN32
    HCERTSTORE hStore = CertOpenSystemStoreA(0, "ROOT");
    if (hStore) {
        PCCERT_CONTEXT pCert = NULL;
        while ((pCert = CertEnumCertificatesInStore(hStore, pCert)) != NULL) {
            if ((pCert->dwCertEncodingType & X509_ASN_ENCODING) != 0 && pCert->cbCertEncoded > 0) {
                if (wolfSSL_CTX_load_verify_buffer(ctx, pCert->pbCertEncoded,
                                                   (long)pCert->cbCertEncoded,
                                                   WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS) {
                    win_ok = 1;
                }
            }
        }
        CertCloseStore(hStore, 0);
    }
#endif
    int def_ok = (wolfSSL_CTX_set_default_verify_paths(ctx) == WOLFSSL_SUCCESS) ? 1 : 0;
    return (win_ok || def_ok) ? 0 : -1;
}

static int is_ip_address(const char *host) {
    if (!host || !host[0]) return 0;
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) return 1;
    if (inet_pton(AF_INET6, host, &a6) == 1) return 1;
    return 0;
}

static int pdns_configure_ssl_host(
    WOLFSSL *ssl,
    const char *hostname,
    const struct sockaddr *remote_addr,
    int insecure_skip_verify
) {
    if (!ssl) return -1;
    char host_buf[264];
    const char *eff = NULL;
    size_t hlen = 0;

    if (hostname && hostname[0]) {
        hlen = strlen(hostname);
        if (hlen >= sizeof(host_buf)) {
            return insecure_skip_verify ? 0 : -1;
        }
        memcpy(host_buf, hostname, hlen + 1);
        if (hlen >= 3 && host_buf[0] == '[' && host_buf[hlen - 1] == ']') {
            memmove(host_buf, host_buf + 1, hlen - 2);
            hlen -= 2;
            host_buf[hlen] = '\0';
        }
        char *pct = strchr(host_buf, '%');
        if (pct && strchr(host_buf, ':') != NULL) {
            *pct = '\0';
            hlen = strlen(host_buf);
        }
        while (hlen > 0 && host_buf[hlen - 1] == '.') {
            host_buf[--hlen] = '\0';
        }
        if (hlen > 0) {
            eff = host_buf;
        }
    }

    if (eff) {
        if (!is_ip_address(eff)) {
            if (hlen == 0 || hlen > 255) {
                return insecure_skip_verify ? 0 : -1;
            }
            if (!insecure_skip_verify) {
                if (wolfSSL_set1_host(ssl, eff) != WOLFSSL_SUCCESS) return -1;
                if (wolfSSL_UseSNI(ssl, 0, (void *)eff, (unsigned short)hlen) != WOLFSSL_SUCCESS) return -1;
            } else {
                (void)wolfSSL_UseSNI(ssl, 0, (void *)eff, (unsigned short)hlen);
            }
            return 0;
        }
        if (insecure_skip_verify) return 0;
        WOLFSSL_X509_VERIFY_PARAM *param = wolfSSL_get0_param(ssl);
        if (!param) return -1;
        if (wolfSSL_X509_VERIFY_PARAM_set1_ip_asc(param, eff) != WOLFSSL_SUCCESS) return -1;
        return 0;
    }

    if (insecure_skip_verify) return 0;
    if (!remote_addr) return -1;

    char ip_buf[INET6_ADDRSTRLEN];
    ip_buf[0] = '\0';
    if (remote_addr->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)remote_addr;
        if (!inet_ntop(AF_INET, &s4->sin_addr, ip_buf, sizeof(ip_buf))) return -1;
    } else if (remote_addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)remote_addr;
        if (!inet_ntop(AF_INET6, &s6->sin6_addr, ip_buf, sizeof(ip_buf))) return -1;
    } else {
        return -1;
    }

    WOLFSSL_X509_VERIFY_PARAM *param = wolfSSL_get0_param(ssl);
    if (!param) return -1;
    if (wolfSSL_X509_VERIFY_PARAM_set1_ip_asc(param, ip_buf) != WOLFSSL_SUCCESS) return -1;
    return 0;
}

static void send_conn_close(intptr_t fd, ngtcp2_conn *conn, ngtcp2_path *path,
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
    uint8_t pkt[QUIC_UDP_TX_PKT_BUF_SIZE];
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_ssize nwrite = ngtcp2_conn_write_connection_close(
        conn, path, &pi, pkt, sizeof(pkt), &ccerr, get_ts_ns());
    if (nwrite > 0) {
        if (is_server && peer_addr) {
            (void)pdns_sendto(fd, pkt, (size_t)nwrite, peer_addr, peer_addrlen);
        } else {
            (void)pdns_send(fd, pkt, (size_t)nwrite);
        }
    }
}

static void rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx) {
    (void)rand_ctx;
    if (destlen == 0) return;
    if (wolfSSL_RAND_bytes(dest, (int)destlen) != 1) {
        memset(dest, 0, destlen);
    }
}

static int get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                    uint8_t *token, size_t cidlen, void *user_data) {
    (void)conn;
    (void)user_data;
    if (cidlen > NGTCP2_MAX_CIDLEN) return NGTCP2_ERR_CALLBACK_FAILURE;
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
static int server_remove_connection_id_cb(ngtcp2_conn *conn, const ngtcp2_cid *cid,
                                          void *user_data);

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
    cb->remove_connection_id = server_remove_connection_id_cb;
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
    uint8_t prefix_buf[2];
    size_t prefix_len;
    uint8_t *resp_buf;
    size_t resp_cap;
    size_t resp_len;
    int resp_overflow;
    int done;
    int stream_err;
    int handshake_done;
    int alpn_checked;
    int stream_opened;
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
            size_t off = 0;
            if (ctx->prefix_len < 2) {
                size_t take = 2 - ctx->prefix_len;
                if (take > datalen) take = datalen;
                memcpy(ctx->prefix_buf + ctx->prefix_len, data, take);
                ctx->prefix_len += take;
                off = take;
            }
            size_t rem = datalen - off;
            if (rem > 0) {
                if (rem <= ctx->resp_cap - ctx->resp_len) {
                    memcpy(ctx->resp_buf + ctx->resp_len, data + off, rem);
                    ctx->resp_len += rem;
                } else {
                    ctx->resp_overflow = 1;
                }
            }
            ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
            ngtcp2_conn_extend_max_offset(conn, datalen);
        }
        if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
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

static void client_doq_write(intptr_t fd, client_doq_ctx_t *ctx, ngtcp2_path *path) {
    ngtcp2_pkt_info pi;
    uint8_t pkt[QUIC_UDP_TX_PKT_BUF_SIZE];

    uint64_t ts = get_ts_ns();
    int pkt_iters = 0;
    int sent_any = 0;

    if (!ctx->stream_opened && ctx->handshake_done) {
        if (ngtcp2_conn_open_bidi_stream(ctx->conn, &ctx->stream_id, NULL) == 0) {
            ctx->stream_opened = 1;
        }
    }
    while (ctx->stream_opened && ctx->req_offset < ctx->req_len && pkt_iters < QUIC_MAX_WRITE_PKTS_PER_CALL) {
        pkt_iters++;
        memset(&pi, 0, sizeof(pi));
        ngtcp2_vec vec;
        vec.base = (uint8_t *)(ctx->req_buf + ctx->req_offset);
        vec.len = ctx->req_len - ctx->req_offset;
        ngtcp2_ssize pdatalen = 0;
        ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
            ctx->conn, path, &pi, pkt, sizeof(pkt), &pdatalen,
            NGTCP2_WRITE_STREAM_FLAG_FIN, ctx->stream_id,
            &vec, 1, ts);
        if (pdatalen > 0) {
            ctx->req_offset += (size_t)pdatalen;
        }
        if (nwrite > 0) {
            (void)pdns_send(fd, pkt, (size_t)nwrite);
            sent_any = 1;
        } else {
            break;
        }
    }

    while (pkt_iters < QUIC_MAX_WRITE_PKTS_PER_CALL) {
        pkt_iters++;
        memset(&pi, 0, sizeof(pi));
        ngtcp2_ssize nwrite = ngtcp2_conn_write_pkt(ctx->conn, path, &pi, pkt, sizeof(pkt), ts);
        if (nwrite <= 0) break;
        (void)pdns_send(fd, pkt, (size_t)nwrite);
        sent_any = 1;
    }
    if (sent_any) {
        ngtcp2_conn_update_pkt_tx_time(ctx->conn, ts);
    }
}

WOLFSSL_CTX *polardns_quic_client_ctx_new(
    int is_doh3,
    int insecure_skip_verify,
    const char *ca_certs
) {
    pdns_ensure_wolfssl_init();
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!ctx) return NULL;
    if (ngtcp2_crypto_wolfssl_configure_client_context(ctx) != 0) {
        wolfSSL_CTX_free(ctx);
        return NULL;
    }
    /* DoH3/DoQ client connections do not resume TLS sessions; disable wolfSSL's
     * internal global session cache so server NewSessionTicket messages do not
     * contend on or populate unused cache entries. */
    wolfSSL_CTX_set_session_cache_mode(ctx, WOLFSSL_SESS_CACHE_OFF);
    if (insecure_skip_verify) {
        wolfSSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        if (ca_certs && ca_certs[0]) {
            if (wolfSSL_CTX_load_verify_locations(ctx, ca_certs, NULL) != WOLFSSL_SUCCESS) {
                wolfSSL_CTX_free(ctx);
                return NULL;
            }
        } else {
            if (pdns_load_default_ca(ctx) != 0) {
                wolfSSL_CTX_free(ctx);
                return NULL;
            }
        }
        wolfSSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
    if (is_doh3) {
        const unsigned char alpn[] = "\x02h3";
        wolfSSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1);
    } else {
        const unsigned char alpn[] = "\x03doq";
        wolfSSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1);
    }
    return ctx;
}

void polardns_quic_client_ctx_free(WOLFSSL_CTX *ctx) {
    if (ctx) {
        wolfSSL_CTX_free(ctx);
    }
}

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
) {
    if (!remote_addr || remote_addrlen == 0 || (size_t)remote_addrlen > sizeof(struct sockaddr_storage) ||
        !query || query_len < QUIC_MIN_DNS_MSG_LEN || query_len > QUIC_MAX_DNS_QUERY_LEN ||
        !resp_buf || resp_buf_cap < QUIC_MIN_DNS_MSG_LEN || !out_resp_len) {
        return -1;
    }
    uint64_t eff_timeout_ms = (timeout_ms > 3600000ULL) ? 3600000ULL : timeout_ms;
    uint64_t t0 = get_ts_ns();
    uint64_t deadline = t0 + eff_timeout_ms * 1000000ULL;

    struct sockaddr_storage remote_sa;
    memset(&remote_sa, 0, sizeof(remote_sa));
    memcpy(&remote_sa, remote_addr, (size_t)remote_addrlen);

    int domain = remote_sa.ss_family;
    pdns_ensure_wolfssl_init();
    intptr_t fd = pdns_socket_udp_nonblock(domain);
    if (fd < 0) return -1;

    if (pdns_connect(fd, (const struct sockaddr *)&remote_sa, remote_addrlen) != 0) {
        pdns_close_sock(fd);
        return -1;
    }

    int owns_ctx = (shared_ctx == NULL);
    WOLFSSL_CTX *ctx = shared_ctx ? shared_ctx : polardns_quic_client_ctx_new(0, insecure_skip_verify, ca_certs);
    if (!ctx) {
        pdns_close_sock(fd);
        return -1;
    }

    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (!ssl) {
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
        return -1;
    }
    wolfSSL_set_connect_state(ssl);
    if (pdns_configure_ssl_host(ssl, hostname, (const struct sockaddr *)&remote_sa, insecure_skip_verify) != 0) {
        wolfSSL_free(ssl);
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
        return -1;
    }

    client_doq_ctx_t doq_ctx;
    memset(&doq_ctx, 0, sizeof(doq_ctx));
    doq_ctx.ssl = ssl;
    doq_ctx.conn_ref.get_conn = client_doq_get_conn;
    doq_ctx.conn_ref.user_data = &doq_ctx;
    wolfSSL_set_app_data(ssl, &doq_ctx.conn_ref);

    uint8_t req_stack[QUIC_DOQ_STACK_REQ_CAP];
    int req_heap = (query_len + 2 > sizeof(req_stack));
    uint8_t *req_buf = req_heap ? (uint8_t *)malloc(query_len + 2) : req_stack;
    if (!req_buf) {
        wolfSSL_free(ssl);
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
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
    settings.initial_ts = t0;

    ngtcp2_transport_params params;
    polardns_ngtcp2_default_transport_params(&params);
    params.initial_max_data = QUIC_SERVER_INIT_MAX_DATA;
    params.initial_max_stream_data_bidi_local = QUIC_SERVER_INIT_MAX_STREAM_DATA;
    params.initial_max_stream_data_bidi_remote = QUIC_SERVER_INIT_MAX_STREAM_DATA;
    params.initial_max_stream_data_uni = QUIC_SERVER_INIT_MAX_STREAM_DATA;
    params.initial_max_streams_bidi = QUIC_SERVER_INIT_MAX_STREAMS_BIDI;
    params.initial_max_streams_uni = QUIC_SERVER_INIT_MAX_STREAMS_UNI;
    params.max_idle_timeout = eff_timeout_ms * NGTCP2_MILLISECONDS;

    ngtcp2_cid dcid, scid;
    dcid.datalen = 16;
    scid.datalen = 16;
    if (wolfSSL_RAND_bytes(dcid.data, (int)dcid.datalen) != 1 ||
        wolfSSL_RAND_bytes(scid.data, (int)scid.datalen) != 1) {
        if (req_heap) free(req_buf);
        wolfSSL_free(ssl);
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
        return -1;
    }

    struct sockaddr_storage local_sa;
    socklen_t local_salen = sizeof(local_sa);
    memset(&local_sa, 0, sizeof(local_sa));
    if (pdns_getsockname(fd, (struct sockaddr *)&local_sa, &local_salen) != 0 || local_salen == 0) {
        memset(&local_sa, 0, sizeof(local_sa));
        local_sa.ss_family = remote_sa.ss_family;
        local_salen = remote_addrlen;
    }

    ngtcp2_path path;
    memset(&path, 0, sizeof(path));
    path.local.addr = (struct sockaddr *)&local_sa;
    path.local.addrlen = local_salen;
    path.remote.addr = (struct sockaddr *)&remote_sa;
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
        if (req_heap) free(req_buf);
        wolfSSL_free(ssl);
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(doq_ctx.conn, ssl);

    doq_ctx.stream_id = -1;

    uint8_t pkt_buf[CLIENT_PKT_BUF_SIZE];
    int result = -1;

    while (1) {
        if (cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) {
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
            if (doq_ctx.prefix_len == 2) {
                uint16_t wire_len = ((uint16_t)doq_ctx.prefix_buf[0] << 8) | doq_ctx.prefix_buf[1];
                if (wire_len >= 12 && doq_ctx.resp_len == (size_t)wire_len && wire_len <= resp_buf_cap) {
                    // Restore original query ID
                    resp_buf[0] = query[0];
                    resp_buf[1] = query[1];
                    *out_resp_len = wire_len;
                    if (out_rtt_ms) {
                        *out_rtt_ms = (uint32_t)((get_ts_ns() - t0) / 1000000ULL);
                    }
                    result = 0;
                }
            }
            break;
        }

        if (ngtcp2_conn_in_closing_period(doq_ctx.conn) ||
            ngtcp2_conn_in_draining_period(doq_ctx.conn)) {
            break;
        }

        now = get_ts_ns();
        uint64_t expiry = ngtcp2_conn_get_expiry(doq_ctx.conn);
        if (expiry != UINT64_MAX && expiry <= now) {
            if (ngtcp2_conn_handle_expiry(doq_ctx.conn, now) != 0) {
                break;
            }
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

        uint64_t max_poll_ms = (cancel_flag && cancel_fd < 0) ? QUIC_CLIENT_POLL_MAX_MS_WIN_CANCEL : QUIC_CLIENT_POLL_MAX_MS_POSIX;
        uint64_t poll_ms_u64 = poll_timeout_ns / 1000000ULL;
        if (poll_ms_u64 < QUIC_CLIENT_POLL_MIN_MS) poll_ms_u64 = QUIC_CLIENT_POLL_MIN_MS;
        if (poll_ms_u64 > max_poll_ms) poll_ms_u64 = max_poll_ms;
        int poll_timeout_ms = (int)poll_ms_u64;

        int poll_cancelled = 0;
        int poll_readable = 0;
        int poll_res = pdns_poll_client(fd, cancel_fd, poll_timeout_ms, &poll_cancelled, &poll_readable);
        if (poll_cancelled || (cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE))) {
            result = -2;
            break;
        }
        if (poll_readable) {
            int fatal_read = 0;
            uint64_t recv_ts = get_ts_ns();
            for (int recv_iters = 0; recv_iters < QUIC_MAX_RECV_PKTS_PER_BATCH; recv_iters++) {
                int nread = pdns_recv(fd, pkt_buf, CLIENT_PKT_BUF_SIZE);
                if (nread <= 0) break;
                ngtcp2_pkt_info pi;
                memset(&pi, 0, sizeof(pi));
                int read_rc = ngtcp2_conn_read_pkt(doq_ctx.conn, &path, &pi, pkt_buf, (size_t)nread, recv_ts);
                if (read_rc != 0) {
                    if (read_rc == NGTCP2_ERR_DROP_CONN || read_rc == NGTCP2_ERR_DRAINING ||
                        read_rc == NGTCP2_ERR_CLOSING || read_rc == NGTCP2_ERR_CRYPTO) {
                        fatal_read = 1;
                    }
                    break;
                }
                if (doq_ctx.done || doq_ctx.stream_err || doq_ctx.resp_overflow) break;
            }
            if (fatal_read) break;
        } else if (poll_res < 0) {
            break;
        }
    }

    send_conn_close(fd, doq_ctx.conn, &path, NULL, 0, 0, (result == 0) ? 0 : 1, (result == 0) ? 1 : 0);

    if (req_heap) free(req_buf);
    ngtcp2_conn_del(doq_ctx.conn);
    wolfSSL_free(ssl);
    if (owns_ctx) wolfSSL_CTX_free(ctx);
    pdns_close_sock(fd);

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
    int content_type_ok;
    int has_content_type;
    int streams_opened;
    int req_submitted;
    int handshake_done;
    int alpn_checked;
    int done;
    int stream_err;
} client_doh3_ctx_t;

static int pdns_ascii_tolower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static int pdns_is_dns_content_type(const uint8_t *val, size_t len) {
    static const char prefix[] = "application/dns-message";
    size_t plen = 23;
    if (!val || len < plen) return 0;
    for (size_t i = 0; i < plen; i++) {
        if (pdns_ascii_tolower(val[i]) != (int)prefix[i]) return 0;
    }
    if (len == plen) return 1;
    uint8_t next = val[plen];
    return (next == ';' || next == ' ' || next == '\t');
}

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
    return 1;
}

static int doh3_recv_data_cb(
    nghttp3_conn *conn, int64_t stream_id,
    const uint8_t *data, size_t datalen,
    void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    if (ctx->req_stream_id < 0 || stream_id != ctx->req_stream_id) return 0;
    if (datalen > 0) {
        if (datalen <= ctx->resp_cap - ctx->resp_len) {
            memcpy(ctx->resp_buf + ctx->resp_len, data, datalen);
            ctx->resp_len += datalen;
        } else {
            ctx->resp_overflow = 1;
        }
    }
    return 0;
}

static int doh3_recv_header_cb(
    nghttp3_conn *conn, int64_t stream_id,
    int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value,
    uint8_t flags, void *user_data, void *stream_user_data) {
    (void)conn; (void)flags; (void)name; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    if (ctx->req_stream_id < 0 || stream_id != ctx->req_stream_id) return 0;
    if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        if (v.len == 3 &&
            v.base[0] >= '0' && v.base[0] <= '9' &&
            v.base[1] >= '0' && v.base[1] <= '9' &&
            v.base[2] >= '0' && v.base[2] <= '9') {
            ctx->status_code = (v.base[0] - '0') * 100 + (v.base[1] - '0') * 10 + (v.base[2] - '0');
        } else {
            ctx->status_code = -1;
        }
    } else if (token == NGHTTP3_QPACK_TOKEN_CONTENT_TYPE) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        ctx->has_content_type = 1;
        ctx->content_type_ok = pdns_is_dns_content_type(v.base, v.len);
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
    if (stream_id == ctx->req_stream_id) {
        ctx->stream_err = 1;
    }
    return 0;
}

static int doh3_reset_stream_cb(
    nghttp3_conn *conn, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    ngtcp2_conn_shutdown_stream_write(ctx->conn, 0, stream_id, app_error_code);
    if (stream_id == ctx->req_stream_id) {
        ctx->stream_err = 1;
    }
    return 0;
}

static int doh3_end_stream_cb(
    nghttp3_conn *conn, int64_t stream_id,
    void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    if (ctx->req_stream_id >= 0 && stream_id == ctx->req_stream_id) {
        ctx->done = 1;
    }
    return 0;
}

static int client_doh3_extend_max_stream_data(
    ngtcp2_conn *conn, int64_t stream_id, uint64_t max_data,
    void *user_data, void *stream_user_data) {
    (void)conn; (void)max_data; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    if (ctx->h3) {
        (void)nghttp3_conn_unblock_stream(ctx->h3, stream_id);
    }
    return 0;
}

static int client_doh3_recv_stream_data(
    ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t offset, const uint8_t *data, size_t datalen,
    void *user_data, void *stream_user_data) {
    (void)offset; (void)stream_user_data;
    client_doh3_ctx_t *ctx = (client_doh3_ctx_t *)user_data;
    int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) ? 1 : 0;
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
    if (ngtcp2_conn_get_streams_uni_left(ctx->conn) < 3) return;
    if (ngtcp2_conn_open_uni_stream(ctx->conn, &ctx->ctrl_stream_id, NULL) != 0) {
        ctx->stream_err = 1;
        return;
    }
    if (ngtcp2_conn_open_uni_stream(ctx->conn, &ctx->qenc_stream_id, NULL) != 0) {
        ctx->stream_err = 1;
        return;
    }
    if (ngtcp2_conn_open_uni_stream(ctx->conn, &ctx->qdec_stream_id, NULL) != 0) {
        ctx->stream_err = 1;
        return;
    }
    if (nghttp3_conn_bind_control_stream(ctx->h3, ctx->ctrl_stream_id) != 0 ||
        nghttp3_conn_bind_qpack_streams(ctx->h3, ctx->qenc_stream_id, ctx->qdec_stream_id) != 0) {
        ctx->stream_err = 1;
        return;
    }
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
    } else {
        ctx->stream_err = 1;
    }
}

static void client_doh3_write(intptr_t fd, client_doh3_ctx_t *ctx, ngtcp2_path *path) {
    ngtcp2_pkt_info pi;
    uint8_t pkt[QUIC_UDP_TX_PKT_BUF_SIZE];

    uint64_t ts = get_ts_ns();
    int pkt_iters = 0;
    int sent_any = 0;

    while (ctx->streams_opened && pkt_iters < QUIC_MAX_WRITE_PKTS_PER_CALL) {
        pkt_iters++;
        int64_t stream_id = -1;
        int fin = 0;
        nghttp3_vec svec[16];
        nghttp3_ssize sveccnt = nghttp3_conn_writev_stream(ctx->h3, &stream_id, &fin, svec, 16);
        if (sveccnt < 0 || stream_id == -1 || (sveccnt == 0 && !fin)) break;

        ngtcp2_vec tvec[16];
        for (int i = 0; i < (int)sveccnt; i++) {
            tvec[i].base = svec[i].base;
            tvec[i].len = svec[i].len;
        }
        ngtcp2_ssize pdatalen = -1;
        uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
        memset(&pi, 0, sizeof(pi));
        ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
            ctx->conn, path, &pi, pkt, sizeof(pkt), &pdatalen,
            flags, stream_id, tvec, (size_t)sveccnt, ts);
        if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
            nghttp3_conn_block_stream(ctx->h3, stream_id);
            continue;
        }
        if (pdatalen >= 0) {
            nghttp3_conn_add_write_offset(ctx->h3, stream_id, (size_t)pdatalen);
        }
        if (nwrite > 0) {
            (void)pdns_send(fd, pkt, (size_t)nwrite);
            sent_any = 1;
        } else {
            break;
        }
    }

    while (pkt_iters < QUIC_MAX_WRITE_PKTS_PER_CALL) {
        pkt_iters++;
        memset(&pi, 0, sizeof(pi));
        ngtcp2_ssize nwrite = ngtcp2_conn_write_pkt(ctx->conn, path, &pi, pkt, sizeof(pkt), ts);
        if (nwrite <= 0) break;
        (void)pdns_send(fd, pkt, (size_t)nwrite);
        sent_any = 1;
    }
    if (sent_any) {
        ngtcp2_conn_update_pkt_tx_time(ctx->conn, ts);
    }
}

int polardns_quic_client_doh3(
    WOLFSSL_CTX *shared_ctx,
    const struct sockaddr *remote_addr,
    socklen_t remote_addrlen,
    const char *hostname,
    uint16_t port,
    const char *path_str,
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
) {
    if (!remote_addr || remote_addrlen == 0 || (size_t)remote_addrlen > sizeof(struct sockaddr_storage) ||
        !query || query_len < QUIC_MIN_DNS_MSG_LEN || query_len > QUIC_MAX_DNS_QUERY_LEN ||
        !resp_buf || resp_buf_cap < QUIC_MIN_DNS_MSG_LEN || !out_resp_len) {
        return -1;
    }
    uint64_t eff_timeout_ms = (timeout_ms > 3600000ULL) ? 3600000ULL : timeout_ms;
    uint64_t t0 = get_ts_ns();
    uint64_t deadline = t0 + eff_timeout_ms * 1000000ULL;

    struct sockaddr_storage remote_sa;
    memset(&remote_sa, 0, sizeof(remote_sa));
    memcpy(&remote_sa, remote_addr, (size_t)remote_addrlen);

    int domain = remote_sa.ss_family;
    pdns_ensure_wolfssl_init();
    intptr_t fd = pdns_socket_udp_nonblock(domain);
    if (fd < 0) return -1;

    if (pdns_connect(fd, (const struct sockaddr *)&remote_sa, remote_addrlen) != 0) {
        pdns_close_sock(fd);
        return -1;
    }

    int owns_ctx = (shared_ctx == NULL);
    WOLFSSL_CTX *ctx = shared_ctx ? shared_ctx : polardns_quic_client_ctx_new(1, insecure_skip_verify, ca_certs);
    if (!ctx) {
        pdns_close_sock(fd);
        return -1;
    }

    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (!ssl) {
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
        return -1;
    }
    wolfSSL_set_connect_state(ssl);
    if (pdns_configure_ssl_host(ssl, hostname, (const struct sockaddr *)&remote_sa, insecure_skip_verify) != 0) {
        wolfSSL_free(ssl);
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
        return -1;
    }

    client_doh3_ctx_t doh3_ctx;
    memset(&doh3_ctx, 0, sizeof(doh3_ctx));
    doh3_ctx.req_stream_id = -1;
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
    cb.extend_max_stream_data = client_doh3_extend_max_stream_data;

    ngtcp2_settings settings;
    polardns_ngtcp2_default_settings(&settings);
    settings.initial_ts = t0;

    ngtcp2_transport_params params;
    polardns_ngtcp2_default_transport_params(&params);
    params.initial_max_data = QUIC_SERVER_INIT_MAX_DATA;
    params.initial_max_stream_data_bidi_local = QUIC_SERVER_INIT_MAX_STREAM_DATA;
    params.initial_max_stream_data_bidi_remote = QUIC_SERVER_INIT_MAX_STREAM_DATA;
    params.initial_max_stream_data_uni = QUIC_SERVER_INIT_MAX_STREAM_DATA;
    params.initial_max_streams_bidi = QUIC_SERVER_INIT_MAX_STREAMS_BIDI;
    params.initial_max_streams_uni = QUIC_SERVER_INIT_MAX_STREAMS_UNI;
    params.max_idle_timeout = eff_timeout_ms * NGTCP2_MILLISECONDS;

    ngtcp2_cid dcid, scid;
    dcid.datalen = 16;
    scid.datalen = 16;
    if (wolfSSL_RAND_bytes(dcid.data, (int)dcid.datalen) != 1 ||
        wolfSSL_RAND_bytes(scid.data, (int)scid.datalen) != 1) {
        wolfSSL_free(ssl);
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
        return -1;
    }

    struct sockaddr_storage local_sa;
    socklen_t local_salen = sizeof(local_sa);
    memset(&local_sa, 0, sizeof(local_sa));
    if (pdns_getsockname(fd, (struct sockaddr *)&local_sa, &local_salen) != 0 || local_salen == 0) {
        memset(&local_sa, 0, sizeof(local_sa));
        local_sa.ss_family = remote_sa.ss_family;
        local_salen = remote_addrlen;
    }

    ngtcp2_path path;
    memset(&path, 0, sizeof(path));
    path.local.addr = (struct sockaddr *)&local_sa;
    path.local.addrlen = local_salen;
    path.remote.addr = (struct sockaddr *)&remote_sa;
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
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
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
    h3_settings.max_field_section_size = QUIC_SERVER_DEFAULT_MAX_HEADER_LIST_SIZE;

    rv = polardns_nghttp3_client_new(&doh3_ctx.h3, &h3_cb, &h3_settings, &doh3_ctx);
    if (rv != 0) {
        ngtcp2_conn_del(doh3_ctx.conn);
        wolfSSL_free(ssl);
        if (owns_ctx) wolfSSL_CTX_free(ctx);
        pdns_close_sock(fd);
        return -1;
    }

    char authority_buf[288];
    const char *h_str = hostname ? hostname : "";
    int needs_brackets = (strchr(h_str, ':') != NULL && h_str[0] != '[');
    if (port == 443 || port == 0) {
        if (needs_brackets) {
            snprintf(authority_buf, sizeof(authority_buf), "[%s]", h_str);
        } else {
            snprintf(authority_buf, sizeof(authority_buf), "%s", h_str);
        }
    } else {
        if (needs_brackets) {
            snprintf(authority_buf, sizeof(authority_buf), "[%s]:%u", h_str, port);
        } else {
            snprintf(authority_buf, sizeof(authority_buf), "%s:%u", h_str, port);
        }
    }

    const char *p = (path_str && path_str[0]) ? path_str : "/dns-query";
    const char *ua = (user_agent && user_agent[0]) ? user_agent : "PolarDNS/1.0";

    uint8_t pkt_buf[CLIENT_PKT_BUF_SIZE];
    int result = -1;

    while (1) {
        if (cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) {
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

        if (doh3_ctx.stream_err || doh3_ctx.resp_overflow) {
            result = -1;
            break;
        }

        if (doh3_ctx.done) {
            if (doh3_ctx.status_code == 200 &&
                (!doh3_ctx.has_content_type || doh3_ctx.content_type_ok) &&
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
            if (ngtcp2_conn_handle_expiry(doh3_ctx.conn, now) != 0) {
                break;
            }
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

        uint64_t max_poll_ms = (cancel_flag && cancel_fd < 0) ? QUIC_CLIENT_POLL_MAX_MS_WIN_CANCEL : QUIC_CLIENT_POLL_MAX_MS_POSIX;
        uint64_t poll_ms_u64 = poll_timeout_ns / 1000000ULL;
        if (poll_ms_u64 < QUIC_CLIENT_POLL_MIN_MS) poll_ms_u64 = QUIC_CLIENT_POLL_MIN_MS;
        if (poll_ms_u64 > max_poll_ms) poll_ms_u64 = max_poll_ms;
        int poll_timeout_ms = (int)poll_ms_u64;

        int poll_cancelled = 0;
        int poll_readable = 0;
        int poll_res = pdns_poll_client(fd, cancel_fd, poll_timeout_ms, &poll_cancelled, &poll_readable);
        if (poll_cancelled || (cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE))) {
            result = -2;
            break;
        }
        if (poll_readable) {
            int fatal_read = 0;
            uint64_t recv_ts = get_ts_ns();
            for (int recv_iters = 0; recv_iters < QUIC_MAX_RECV_PKTS_PER_BATCH; recv_iters++) {
                int nread = pdns_recv(fd, pkt_buf, CLIENT_PKT_BUF_SIZE);
                if (nread <= 0) break;
                ngtcp2_pkt_info pi;
                memset(&pi, 0, sizeof(pi));
                int read_rc = ngtcp2_conn_read_pkt(doh3_ctx.conn, &path, &pi, pkt_buf, (size_t)nread, recv_ts);
                if (read_rc != 0) {
                    if (read_rc == NGTCP2_ERR_DROP_CONN || read_rc == NGTCP2_ERR_DRAINING ||
                        read_rc == NGTCP2_ERR_CLOSING || read_rc == NGTCP2_ERR_CRYPTO) {
                        fatal_read = 1;
                    }
                    break;
                }
                if (doh3_ctx.done || doh3_ctx.stream_err || doh3_ctx.resp_overflow) break;
            }
            if (fatal_read) break;
        } else if (poll_res < 0) {
            break;
        }
    }

    send_conn_close(fd, doh3_ctx.conn, &path, NULL, 0, 0, (result == 0) ? 0x0100 : 0x0103, 1);

    nghttp3_conn_del(doh3_ctx.h3);
    ngtcp2_conn_del(doh3_ctx.conn);
    wolfSSL_free(ssl);
    if (owns_ctx) wolfSSL_CTX_free(ctx);
    pdns_close_sock(fd);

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
    pdns_ensure_wolfssl_init();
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

#define QUIC_SERVER_REQ_INLINE_CAP 512
#define QUIC_SERVER_REQ_MAX_CAP 4100

typedef struct server_stream {
    int64_t stream_id;
    uint8_t req_inline[QUIC_SERVER_REQ_INLINE_CAP];
    uint8_t *req_heap;
    size_t req_cap;
    size_t req_len;
    int is_get;
    int is_post;
    int has_dns_query_param;
    int path_invalid;
    int content_type_ok;
    int method_invalid;
    int req_overflow;
    int dispatched;

    uint8_t *resp_buf;
    size_t resp_len;
    size_t resp_off;
    size_t resp_acked;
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
    size_t num_streams;
    struct server_conn_state *next;
};

struct polardns_quic_server {
    int fd;
    int is_doh3;
    struct sockaddr_storage local_sa;
    socklen_t local_salen;
    int has_local_sa;
    WOLFSSL_CTX *default_ctx;
    uint64_t idle_timeout_ns;
    polardns_quic_server_query_cb query_cb;
    void *user_data;
    uint64_t next_conn_id;
    uint64_t next_drive_ts;

    uint64_t max_conn_window;
    uint64_t max_stream_window;
    uint64_t max_streams_bidi;
    uint64_t max_header_list_size;
    char doh_path[256];
    size_t doh_path_len;

    ngtcp2_callbacks callbacks;
    nghttp3_callbacks h3callbacks;

    server_conn_state_t *conns;
    size_t num_conns;
    size_t max_conns;
};

static uint8_t *server_stream_req_ptr(server_stream_t *st) {
    return st->req_heap ? st->req_heap : st->req_inline;
}

static void server_stream_free_req_buf(server_stream_t *st) {
    if (st->req_heap) {
        free(st->req_heap);
        st->req_heap = NULL;
    }
    st->req_cap = 0;
    st->req_len = 0;
}

static int server_stream_append_req(server_stream_t *st, const uint8_t *data, size_t datalen) {
    if (datalen == 0) return 0;
    if (st->req_overflow) return -1;
    if (datalen > QUIC_SERVER_REQ_MAX_CAP - st->req_len) {
        st->req_overflow = 1;
        return -1;
    }
    size_t needed = st->req_len + datalen;
    if (!st->req_heap && needed > sizeof(st->req_inline)) {
        uint8_t *heap = (uint8_t *)malloc(QUIC_SERVER_REQ_MAX_CAP);
        if (!heap) {
            st->req_overflow = 1;
            return -1;
        }
        if (st->req_len > 0) {
            memcpy(heap, st->req_inline, st->req_len);
        }
        st->req_heap = heap;
        st->req_cap = QUIC_SERVER_REQ_MAX_CAP;
    }
    memcpy(server_stream_req_ptr(st) + st->req_len, data, datalen);
    st->req_len += datalen;
    return 0;
}

static int server_get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                           uint8_t *token, size_t cidlen, void *user_data) {
    (void)conn;
    if (cidlen > NGTCP2_MAX_CIDLEN) return NGTCP2_ERR_CALLBACK_FAILURE;
    if (user_data) {
        server_conn_state_t *cs = (server_conn_state_t *)user_data;
        if (cs->num_scids >= SERVER_MAX_SCIDS) {
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    if (wolfSSL_RAND_bytes(cid->data, (int)cidlen) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    if (token) {
        if (wolfSSL_RAND_bytes(token, 16) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (user_data) {
        server_conn_state_t *cs = (server_conn_state_t *)user_data;
        cs->scids[cs->num_scids++] = *cid;
    }
    return 0;
}

static int server_remove_connection_id_cb(ngtcp2_conn *conn, const ngtcp2_cid *cid,
                                          void *user_data) {
    (void)conn;
    if (!cid || !user_data) return 0;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    for (size_t i = 0; i < cs->num_scids; i++) {
        if (cs->scids[i].datalen == cid->datalen &&
            memcmp(cs->scids[i].data, cid->data, cid->datalen) == 0) {
            cs->scids[i] = cs->scids[cs->num_scids - 1];
            cs->num_scids--;
            break;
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
    if (cs->num_streams >= SERVER_MAX_STREAMS_PER_CONN) return NULL;
    st = (server_stream_t *)calloc(1, sizeof(server_stream_t));
    if (!st) return NULL;
    st->stream_id = stream_id;
    st->next = cs->streams;
    cs->streams = st;
    cs->num_streams++;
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
            if (st->req_heap) free(st->req_heap);
            if (st->resp_buf) free(st->resp_buf);
            free(st);
            if (cs->num_streams > 0) cs->num_streams--;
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
        if (st->req_heap) free(st->req_heap);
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
    const polardns_quic_server_t *server,
    const struct sockaddr *remote_addr,
    socklen_t remote_addrlen,
    struct sockaddr_storage *local_sa
) {
    socklen_t local_salen = sizeof(*local_sa);
    if (server && server->has_local_sa) {
        memcpy(local_sa, &server->local_sa, (size_t)server->local_salen);
        local_salen = server->local_salen;
    } else {
        memset(local_sa, 0, sizeof(*local_sa));
        if (!server || pdns_getsockname(server->fd, (struct sockaddr *)local_sa, &local_salen) != 0) {
            memset(local_sa, 0, sizeof(*local_sa));
            local_sa->ss_family = remote_addr->sa_family;
            local_salen = remote_addrlen;
        }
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

static int server_extend_max_stream_data_cb(
    ngtcp2_conn *conn, int64_t stream_id, uint64_t max_data,
    void *user_data, void *stream_user_data) {
    (void)conn; (void)max_data; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    if (cs && cs->h3conn) {
        (void)nghttp3_conn_unblock_stream(cs->h3conn, stream_id);
    }
    return 0;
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
            int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) ? 1 : 0;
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
    if (!st) {
        (void)ngtcp2_conn_shutdown_stream(conn, 0, stream_id, 0x01);
        return 0;
    }

    if (datalen > 0) {
        if (server_stream_append_req(st, data, datalen) != 0) {
            st->dispatched = 1;
            server_stream_free_req_buf(st);
            (void)ngtcp2_conn_shutdown_stream(conn, 0, stream_id, 0x01);
        }
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(conn, datalen);
    }

    if (!st->dispatched && !st->req_overflow && st->req_len >= 2) {
        uint8_t *buf = server_stream_req_ptr(st);
        uint16_t qlen = ((uint16_t)buf[0] << 8) | buf[1];
        if (qlen < 12 || qlen > QUIC_SERVER_REQ_MAX_CAP - 2) {
            st->req_overflow = 1;
            st->dispatched = 1;
            server_stream_free_req_buf(st);
            (void)ngtcp2_conn_shutdown_stream(conn, 0, stream_id, 0x01);
        } else if (st->req_len >= (size_t)(2 + qlen)) {
            st->dispatched = 1;
            const ngtcp2_path *cur_path = ngtcp2_conn_get_path(conn);
            const struct sockaddr *cb_addr = (cur_path && cur_path->remote.addr && cur_path->remote.addrlen > 0)
                ? (const struct sockaddr *)cur_path->remote.addr
                : (const struct sockaddr *)&cs->peer_addr;
            socklen_t cb_addrlen = (cur_path && cur_path->remote.addr && cur_path->remote.addrlen > 0)
                ? (socklen_t)cur_path->remote.addrlen
                : cs->peer_addrlen;
            server->query_cb(
                cs->id,
                stream_id,
                buf + 2,
                qlen,
                cb_addr,
                cb_addrlen,
                server->user_data
            );
            server_stream_free_req_buf(st);
            (void)ngtcp2_conn_shutdown_stream_read(conn, 0, stream_id, 0);
        } else if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
            st->dispatched = 1;
            server_stream_free_req_buf(st);
            (void)ngtcp2_conn_shutdown_stream(conn, 0, stream_id, 0x01);
        }
    } else if (!st->dispatched && !st->req_overflow && (flags & NGTCP2_STREAM_DATA_FLAG_FIN)) {
        st->dispatched = 1;
        server_stream_free_req_buf(st);
        (void)ngtcp2_conn_shutdown_stream(conn, 0, stream_id, 0x01);
    }
    return 0;
}

static int server_acked_stream_data_offset(
    ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
    uint64_t datalen, void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    if (cs->server->is_doh3 && cs->h3conn) {
        nghttp3_conn_add_ack_offset(cs->h3conn, stream_id, (size_t)datalen);
    } else if (!cs->server->is_doh3) {
        server_stream_t *st = server_find_stream(cs, stream_id);
        if (st && st->resp_buf) {
            uint64_t ack_end = offset + datalen;
            if (ack_end > st->resp_acked) {
                st->resp_acked = (size_t)ack_end;
            }
            if (st->resp_off >= st->resp_len && st->resp_acked >= st->resp_len) {
                free(st->resp_buf);
                st->resp_buf = NULL;
                st->resp_ready = 0;
            }
        }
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
    if (ngtcp2_conn_get_streams_uni_left(cs->conn) < 3) return;
    if (ngtcp2_conn_open_uni_stream(cs->conn, &cs->ctrl_stream_id, NULL) == 0 &&
        ngtcp2_conn_open_uni_stream(cs->conn, &cs->qenc_stream_id, NULL) == 0 &&
        ngtcp2_conn_open_uni_stream(cs->conn, &cs->qdec_stream_id, NULL) == 0) {
        if (nghttp3_conn_bind_control_stream(cs->h3conn, cs->ctrl_stream_id) == 0 &&
            nghttp3_conn_bind_qpack_streams(cs->h3conn, cs->qenc_stream_id, cs->qdec_stream_id) == 0) {
            cs->streams_opened = 1;
        }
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

static int pdns_b64url_val(uint8_t ch) {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '-') return 62;
    if (ch == '_') return 63;
    return -1;
}

static size_t pdns_b64url_decode(const uint8_t *src, size_t srclen, uint8_t *dst, size_t dstcap) {
    size_t pad_count = 0;
    while (srclen > 0 && pad_count < 2) {
        if (src[srclen - 1] == '=') {
            srclen--;
            pad_count++;
        } else if (srclen >= 3 && src[srclen - 3] == '%' && src[srclen - 2] == '3' &&
                   (src[srclen - 1] == 'D' || src[srclen - 1] == 'd')) {
            srclen -= 3;
            pad_count++;
        } else {
            break;
        }
    }
    if (srclen == 0 || (srclen % 4) == 1) return 0;
    size_t out = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < srclen; i++) {
        int v = pdns_b64url_val(src[i]);
        if (v < 0) return 0;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out >= dstcap) return 0;
            dst[out++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    return out;
}

static int server_h3_recv_header(
    nghttp3_conn *conn, int64_t stream_id,
    int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value,
    uint8_t flags, void *user_data, void *stream_user_data) {
    (void)conn; (void)name; (void)flags; (void)stream_user_data;
    server_conn_state_t *cs = (server_conn_state_t *)user_data;
    server_stream_t *st = server_find_or_create_stream(cs, stream_id);
    if (!st) return 0;
    nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
    if (token == NGHTTP3_QPACK_TOKEN__METHOD) {
        if (v.len == 3 && memcmp(v.base, "GET", 3) == 0) {
            st->is_get = 1;
            st->is_post = 0;
        } else if (v.len == 4 && memcmp(v.base, "POST", 4) == 0) {
            st->is_post = 1;
            st->is_get = 0;
            if (st->has_dns_query_param) {
                server_stream_free_req_buf(st);
                st->has_dns_query_param = 0;
            }
        } else {
            st->method_invalid = 1;
        }
    } else if (token == NGHTTP3_QPACK_TOKEN__PATH) {
        size_t q_pos = 0;
        while (q_pos < v.len && v.base[q_pos] != '?') q_pos++;
        if (q_pos != cs->server->doh_path_len ||
            memcmp(v.base, cs->server->doh_path, q_pos) != 0) {
            st->path_invalid = 1;
        }
        /* Look for ?dns= or &dns= query parameter for RFC 8484 DoH GET */
        if (!st->is_post && !st->has_dns_query_param && q_pos < v.len) {
            for (size_t i = q_pos; i + 5 <= v.len; i++) {
                if ((v.base[i] == '?' || v.base[i] == '&') &&
                    memcmp(v.base + i + 1, "dns=", 4) == 0) {
                    size_t start = i + 5;
                    size_t end = start;
                    while (end < v.len && v.base[end] != '&') end++;
                    if (end > start && st->req_len == 0) {
                        uint8_t dec_buf[QUIC_SERVER_REQ_MAX_CAP];
                        size_t decoded = pdns_b64url_decode(v.base + start, end - start, dec_buf, sizeof(dec_buf));
                        if (decoded >= 12) {
                            if (server_stream_append_req(st, dec_buf, decoded) == 0) {
                                st->has_dns_query_param = 1;
                            }
                        }
                    }
                    break;
                }
            }
        }
    } else if (token == NGHTTP3_QPACK_TOKEN_CONTENT_TYPE) {
        if (pdns_is_dns_content_type(v.base, v.len)) {
            st->content_type_ok = 1;
        }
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
    if (!st || st->is_get) return 0;
    if (st->has_dns_query_param) {
        server_stream_free_req_buf(st);
        st->has_dns_query_param = 0;
    }
    if (datalen > 0) {
        (void)server_stream_append_req(st, data, datalen);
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
    server_stream_t *st = server_find_stream(cs, stream_id);
    if (!st || st->dispatched) return 0;
    int valid_req = !st->method_invalid &&
                    !st->path_invalid &&
                    !st->req_overflow &&
                    (st->is_get || st->is_post) &&
                    (!st->is_post || st->content_type_ok) &&
                    (!st->is_get || st->has_dns_query_param) &&
                    st->req_len >= 12;
    if (valid_req) {
        st->dispatched = 1;
        const ngtcp2_path *cur_path = ngtcp2_conn_get_path(cs->conn);
        const struct sockaddr *cb_addr = (cur_path && cur_path->remote.addr && cur_path->remote.addrlen > 0)
            ? (const struct sockaddr *)cur_path->remote.addr
            : (const struct sockaddr *)&cs->peer_addr;
        socklen_t cb_addrlen = (cur_path && cur_path->remote.addr && cur_path->remote.addrlen > 0)
            ? (socklen_t)cur_path->remote.addrlen
            : cs->peer_addrlen;
        cs->server->query_cb(
            cs->id,
            stream_id,
            server_stream_req_ptr(st),
            st->req_len,
            cb_addr,
            cb_addrlen,
            cs->server->user_data
        );
        server_stream_free_req_buf(st);
    } else {
        st->dispatched = 1;
        server_stream_free_req_buf(st);
        const char *st_str = "400";
        if (st->path_invalid) st_str = "404";
        else if (st->method_invalid || (!st->is_get && !st->is_post)) st_str = "405";
        else if (st->req_overflow) st_str = "413";
        else if (st->is_post && !st->content_type_ok) st_str = "415";

        nghttp3_nv nva[2];
        nva[0].name = (uint8_t *)":status";
        nva[0].namelen = 7;
        nva[0].value = (uint8_t *)st_str;
        nva[0].valuelen = 3;
        nva[0].flags = NGHTTP3_NV_FLAG_NONE;
        nva[1].name = (uint8_t *)"content-length";
        nva[1].namelen = 14;
        nva[1].value = (uint8_t *)"0";
        nva[1].valuelen = 1;
        nva[1].flags = NGHTTP3_NV_FLAG_NONE;
        (void)nghttp3_conn_submit_response(conn, stream_id, nva, 2, NULL);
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
    if (!st || !st->resp_ready || !st->resp_buf) {
        *pflags = NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }
    size_t rem = st->resp_len - st->resp_off;
    if (rem == 0) {
        *pflags = NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }
    vec[0].base = st->resp_buf + st->resp_off;
    vec[0].len = rem;
    st->resp_off += rem;
    *pflags = NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

static void server_conn_write(polardns_quic_server_t *server, server_conn_state_t *cs) {
    ngtcp2_pkt_info pi;
    uint8_t pkt[QUIC_UDP_TX_PKT_BUF_SIZE];
    struct sockaddr_storage local_sa;
    struct sockaddr_storage remote_sa;
    socklen_t remote_salen = cs->peer_addrlen;
    const ngtcp2_path *cur_path = ngtcp2_conn_get_path(cs->conn);
    if (cur_path && cur_path->remote.addr && cur_path->remote.addrlen > 0 &&
        cur_path->remote.addrlen <= sizeof(remote_sa)) {
        memcpy(&remote_sa, cur_path->remote.addr, cur_path->remote.addrlen);
        remote_salen = (socklen_t)cur_path->remote.addrlen;
    } else {
        memcpy(&remote_sa, &cs->peer_addr, (size_t)cs->peer_addrlen);
    }
    ngtcp2_path path;
    server_init_path(&path, server, (struct sockaddr *)&remote_sa, remote_salen, &local_sa);

    if (server->is_doh3 && !cs->streams_opened && (cs->handshake_done || ngtcp2_conn_get_handshake_completed(cs->conn))) {
        server_setup_h3_streams(cs);
    }

    uint64_t ts = get_ts_ns();
    int pkt_iters = 0;
    int sent_any = 0;

    if (server->is_doh3 && cs->streams_opened) {
        while (pkt_iters < QUIC_MAX_WRITE_PKTS_PER_CALL) {
            pkt_iters++;
            int64_t stream_id = -1;
            int fin = 0;
            nghttp3_vec svec[16];
            nghttp3_ssize sveccnt = nghttp3_conn_writev_stream(cs->h3conn, &stream_id, &fin, svec, 16);
            if (sveccnt < 0 || stream_id == -1 || (sveccnt == 0 && !fin)) break;

            ngtcp2_vec tvec[16];
            for (int i = 0; i < (int)sveccnt; i++) {
                tvec[i].base = svec[i].base;
                tvec[i].len = svec[i].len;
            }
            ngtcp2_ssize pdatalen = -1;
            uint32_t flags = fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
            memset(&pi, 0, sizeof(pi));
            ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
                cs->conn, &path, &pi, pkt, sizeof(pkt), &pdatalen,
                flags, stream_id, tvec, (size_t)sveccnt, ts);
            if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                nghttp3_conn_block_stream(cs->h3conn, stream_id);
                continue;
            }
            if (nwrite == NGTCP2_ERR_STREAM_SHUT_WR || nwrite == NGTCP2_ERR_STREAM_NOT_FOUND) {
                (void)nghttp3_conn_shutdown_stream_write(cs->h3conn, stream_id);
                continue;
            }
            if (pdatalen >= 0) {
                nghttp3_conn_add_write_offset(cs->h3conn, stream_id, (size_t)pdatalen);
            }
            if (nwrite > 0) {
                (void)pdns_sendto(server->fd, pkt, (size_t)nwrite, path.remote.addr, (socklen_t)path.remote.addrlen);
                sent_any = 1;
            } else {
                break;
            }
        }
    } else if (!server->is_doh3) {
        server_stream_t *st = cs->streams;
        while (st && pkt_iters < QUIC_MAX_WRITE_PKTS_PER_CALL) {
            while (st->resp_ready && st->resp_buf && st->resp_off < st->resp_len && pkt_iters < QUIC_MAX_WRITE_PKTS_PER_CALL) {
                pkt_iters++;
                ngtcp2_vec vec;
                vec.base = st->resp_buf + st->resp_off;
                vec.len = st->resp_len - st->resp_off;
                ngtcp2_ssize pdatalen = 0;
                memset(&pi, 0, sizeof(pi));
                ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
                    cs->conn, &path, &pi, pkt, sizeof(pkt), &pdatalen,
                    NGTCP2_WRITE_STREAM_FLAG_FIN, st->stream_id,
                    &vec, 1, ts);
                if (pdatalen > 0) {
                    st->resp_off += (size_t)pdatalen;
                }
                if (nwrite > 0) {
                    (void)pdns_sendto(server->fd, pkt, (size_t)nwrite, path.remote.addr, (socklen_t)path.remote.addrlen);
                    sent_any = 1;
                } else {
                    if (nwrite == NGTCP2_ERR_STREAM_NOT_FOUND || nwrite == NGTCP2_ERR_STREAM_SHUT_WR) {
                        free(st->resp_buf);
                        st->resp_buf = NULL;
                        st->resp_ready = 0;
                    }
                    break;
                }
            }
            if (st->resp_ready && st->resp_buf && st->resp_off >= st->resp_len) {
                /* Keep st->resp_buf alive until server_acked_stream_data_offset or stream close for ngtcp2 retransmissions. */
                st->resp_ready = 0;
            }
            st = st->next;
        }
    }

    while (pkt_iters < QUIC_MAX_WRITE_PKTS_PER_CALL) {
        pkt_iters++;
        memset(&pi, 0, sizeof(pi));
        ngtcp2_ssize nwrite = ngtcp2_conn_write_pkt(cs->conn, &path, &pi, pkt, sizeof(pkt), ts);
        if (nwrite <= 0) break;
        (void)pdns_sendto(server->fd, pkt, (size_t)nwrite, path.remote.addr, (socklen_t)path.remote.addrlen);
        sent_any = 1;
    }
    if (sent_any) {
        ngtcp2_conn_update_pkt_tx_time(cs->conn, ts);
    }
}

static server_conn_state_t *server_create_conn(
    polardns_quic_server_t *server,
    const ngtcp2_pkt_hd *hd,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen
) {
    if (!peer_addr || peer_addrlen == 0 || (size_t)peer_addrlen > sizeof(struct sockaddr_storage)) {
        return NULL;
    }
    size_t pending_count = 0;
    server_conn_state_t *it_cs = server->conns;
    while (it_cs) {
        if (!it_cs->handshake_done) pending_count++;
        it_cs = it_cs->next;
    }
    size_t max_pending = server->max_conns / 4;
    if (max_pending < 16) max_pending = 16;

    if ((server->max_conns > 0 && server->num_conns >= server->max_conns) || pending_count >= max_pending) {
        server_conn_state_t **oldest_pending_pp = NULL;
        server_conn_state_t **cur_pp = &server->conns;
        while (*cur_pp) {
            if (!(*cur_pp)->handshake_done) {
                if (!oldest_pending_pp || (*cur_pp)->last_activity_ts < (*oldest_pending_pp)->last_activity_ts) {
                    oldest_pending_pp = cur_pp;
                }
            }
            cur_pp = &(*cur_pp)->next;
        }
        if (oldest_pending_pp) {
            server_conn_state_t *victim = *oldest_pending_pp;
            *oldest_pending_pp = victim->next;
            server_free_conn(victim);
            if (server->num_conns > 0) server->num_conns--;
        } else if (server->max_conns > 0 && server->num_conns >= server->max_conns) {
            /* Never evict authenticated established connections for an unauthenticated Initial */
            return NULL;
        }
    }
    server_conn_state_t *cs = (server_conn_state_t *)calloc(1, sizeof(server_conn_state_t));
    if (!cs) return NULL;
    cs->id = ++server->next_conn_id;
    cs->server = server;
    memcpy(&cs->peer_addr, peer_addr, (size_t)peer_addrlen);
    cs->peer_addrlen = peer_addrlen;
    cs->odcid = hd->dcid;

    cs->scids[0].datalen = 8;
    if (wolfSSL_RAND_bytes(cs->scids[0].data, 8) != 1) {
        free(cs);
        return NULL;
    }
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
    params.initial_max_stream_data_bidi_local = server->max_stream_window;
    params.initial_max_stream_data_bidi_remote = server->max_stream_window;
    params.initial_max_stream_data_uni = server->max_stream_window;
    params.initial_max_data = server->max_conn_window;
    params.initial_max_streams_bidi = server->max_streams_bidi;
    params.initial_max_streams_uni = QUIC_SERVER_INIT_MAX_STREAMS_UNI;
    params.active_connection_id_limit = SERVER_MAX_SCIDS;
    params.max_idle_timeout = server->idle_timeout_ns;
    params.original_dcid = hd->dcid;
    params.original_dcid_present = 1;

    struct sockaddr_storage local_sa;
    ngtcp2_path path;
    server_init_path(&path, server, peer_addr, peer_addrlen, &local_sa);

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
        h3settings.max_field_section_size = server->max_header_list_size;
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
    server->num_conns++;
    server->next_drive_ts = 0;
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
    if (fd < 0 || !default_ctx || !query_cb) return NULL;
    polardns_quic_server_t *s = (polardns_quic_server_t *)calloc(1, sizeof(polardns_quic_server_t));
    if (!s) return NULL;
    s->fd = fd;
    s->is_doh3 = is_doh3;
    s->local_salen = sizeof(s->local_sa);
    if (pdns_getsockname(fd, (struct sockaddr *)&s->local_sa, &s->local_salen) == 0 && s->local_salen > 0) {
        s->has_local_sa = 1;
    }
    s->default_ctx = default_ctx;
    s->idle_timeout_ns = (uint64_t)idle_timeout_ms * 1000000ULL;
    if (s->idle_timeout_ns == 0) s->idle_timeout_ns = QUIC_SERVER_DEFAULT_IDLE_TIMEOUT_NS;
    s->query_cb = query_cb;
    s->user_data = user_data;

    s->max_conn_window = QUIC_SERVER_INIT_MAX_DATA;
    s->max_stream_window = QUIC_SERVER_INIT_MAX_STREAM_DATA;
    s->max_streams_bidi = QUIC_SERVER_INIT_MAX_STREAMS_BIDI;
    s->max_header_list_size = QUIC_SERVER_DEFAULT_MAX_HEADER_LIST_SIZE;
    memcpy(s->doh_path, "/dns-query", 11);
    s->doh_path_len = 10;

    polardns_ngtcp2_init_server_callbacks(
        &s->callbacks,
        server_recv_stream_data,
        server_acked_stream_data_offset,
        server_stream_close,
        NULL,
        server_handshake_completed
    );

    s->max_conns = SERVER_DEFAULT_MAX_CONNS;

    if (is_doh3) {
        s->callbacks.extend_max_stream_data = server_extend_max_stream_data_cb;
        memset(&s->h3callbacks, 0, sizeof(s->h3callbacks));
        s->h3callbacks.recv_header = server_h3_recv_header;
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

static void server_unlink_and_free_conn(polardns_quic_server_t *server, server_conn_state_t *target) {
    server_conn_state_t **pcs = &server->conns;
    while (*pcs) {
        if (*pcs == target) {
            *pcs = target->next;
            server_free_conn(target);
            if (server->num_conns > 0) server->num_conns--;
            break;
        }
        pcs = &(*pcs)->next;
    }
}

int polardns_quic_server_process_datagram(
    polardns_quic_server_t *server,
    const uint8_t *data,
    size_t datalen,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen
) {
    if (!server || !data || datalen == 0 || !peer_addr || peer_addrlen == 0 || (size_t)peer_addrlen > sizeof(struct sockaddr_storage)) return -1;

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
            if (!match && vc.version != 0 && !cs->handshake_done &&
                vc.dcidlen == cs->odcid.datalen &&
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

    int is_new_conn = 0;
    if (!matched) {
        ngtcp2_pkt_hd hd;
        rv = ngtcp2_accept(&hd, data, datalen);
        if (rv == 0) {
            matched = server_create_conn(server, &hd, peer_addr, peer_addrlen);
            is_new_conn = (matched != NULL);
        }
    }

    if (!matched) {
        return -1;
    }

    struct sockaddr_storage local_sa;
    struct sockaddr_storage remote_sa;
    memset(&remote_sa, 0, sizeof(remote_sa));
    memcpy(&remote_sa, peer_addr, (size_t)peer_addrlen);
    ngtcp2_path path;
    server_init_path(&path, server, (struct sockaddr *)&remote_sa, peer_addrlen, &local_sa);

    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    uint64_t now = get_ts_ns();

    int read_rc = ngtcp2_conn_read_pkt(matched->conn, &path, &pi, data, datalen, now);
    server->next_drive_ts = 0;

    if (read_rc == 0) {
        matched->last_activity_ts = now;
        const ngtcp2_path *cur_path = ngtcp2_conn_get_path(matched->conn);
        if (cur_path && cur_path->remote.addr && cur_path->remote.addrlen > 0 &&
            cur_path->remote.addrlen <= sizeof(matched->peer_addr)) {
            memcpy(&matched->peer_addr, cur_path->remote.addr, cur_path->remote.addrlen);
            matched->peer_addrlen = (socklen_t)cur_path->remote.addrlen;
        }
    } else if (is_new_conn) {
        server_unlink_and_free_conn(server, matched);
        return read_rc;
    }

    if (read_rc == NGTCP2_ERR_DROP_CONN) {
        server_unlink_and_free_conn(server, matched);
        return read_rc;
    }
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
                (void)pdns_sendto(server->fd, close_pkt, (size_t)nwrite,
                                  path.remote.addr, (socklen_t)path.remote.addrlen);
            }
            if (!ngtcp2_conn_in_closing_period(matched->conn) &&
                !ngtcp2_conn_in_draining_period(matched->conn)) {
                server_unlink_and_free_conn(server, matched);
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
    if (!server || !resp || resp_len == 0 || resp_len > QUIC_MAX_DNS_RESP_LEN) return -1;
    server_conn_state_t *cs = server_find_conn_by_id(server, conn_id);
    if (!cs || !cs->conn) return -1;
    if (ngtcp2_conn_in_closing_period(cs->conn) || ngtcp2_conn_in_draining_period(cs->conn)) return -1;
    server_stream_t *st = server_find_stream(cs, stream_id);
    if (!st || st->resp_buf != NULL) return -1;

    if (server->is_doh3) {
        if (!cs->h3conn) return -1;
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
            free(st->resp_buf);
            st->resp_buf = NULL;
            st->resp_len = 0;
            st->resp_ready = 0;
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
        st->resp_acked = 0;
        st->resp_ready = 1;
    }

    server->next_drive_ts = 0;
    server_conn_write(server, cs);
    return 0;
}

int polardns_quic_server_reset_stream(
    polardns_quic_server_t *server,
    uint64_t conn_id,
    int64_t stream_id
) {
    if (!server) return -1;
    server_conn_state_t *cs = server_find_conn_by_id(server, conn_id);
    if (!cs || !cs->conn) return -1;
    if (ngtcp2_conn_in_closing_period(cs->conn) || ngtcp2_conn_in_draining_period(cs->conn)) return -1;
    server_stream_t *st = server_find_stream(cs, stream_id);
    if (!st) return -1;
    if (server->is_doh3 && cs->h3conn) {
        nghttp3_nv nva[2];
        nva[0].name = (uint8_t *)":status";
        nva[0].namelen = 7;
        nva[0].value = (uint8_t *)"503";
        nva[0].valuelen = 3;
        nva[0].flags = NGHTTP3_NV_FLAG_NONE;
        nva[1].name = (uint8_t *)"content-length";
        nva[1].namelen = 14;
        nva[1].value = (uint8_t *)"0";
        nva[1].valuelen = 1;
        nva[1].flags = NGHTTP3_NV_FLAG_NONE;
        if (nghttp3_conn_submit_response(cs->h3conn, stream_id, nva, 2, NULL) != 0) {
            (void)ngtcp2_conn_shutdown_stream(cs->conn, 0, stream_id, 0x010c);
        }
    } else {
        (void)ngtcp2_conn_shutdown_stream(cs->conn, 0, stream_id, 0x01);
    }
    server->next_drive_ts = 0;
    server_conn_write(server, cs);
    return 0;
}

int polardns_quic_server_drive(
    polardns_quic_server_t *server,
    int *out_timeout_ms
) {
    if (!server) return -1;
    if (!server->conns) {
        server->next_drive_ts = 0;
        if (out_timeout_ms) *out_timeout_ms = QUIC_SERVER_DRIVE_MAX_TIMEOUT_MS;
        return 0;
    }
    uint64_t now = get_ts_ns();
    if (server->next_drive_ts != 0 && now < server->next_drive_ts) {
        uint64_t rem_ns = server->next_drive_ts - now;
        int t_ms = (int)(rem_ns / 1000000ULL);
        if (t_ms < QUIC_SERVER_DRIVE_MIN_TIMEOUT_MS) t_ms = QUIC_SERVER_DRIVE_MIN_TIMEOUT_MS;
        if (t_ms > QUIC_SERVER_DRIVE_MAX_TIMEOUT_MS) t_ms = QUIC_SERVER_DRIVE_MAX_TIMEOUT_MS;
        if (out_timeout_ms) *out_timeout_ms = t_ms;
        return 0;
    }
    uint64_t min_timeout_ns = QUIC_SERVER_DRIVE_DEFAULT_MIN_NS;

    server_conn_state_t **pcs = &server->conns;
    while (*pcs) {
        server_conn_state_t *cs = *pcs;

        uint64_t eff_idle_ns = cs->handshake_done ? server->idle_timeout_ns :
            (server->idle_timeout_ns < QUIC_SERVER_HANDSHAKE_TIMEOUT_NS ? server->idle_timeout_ns : QUIC_SERVER_HANDSHAKE_TIMEOUT_NS);
        uint64_t elapsed = (now >= cs->last_activity_ts) ? (now - cs->last_activity_ts) : 0;
        if (elapsed >= eff_idle_ns) {
            *pcs = cs->next;
            server_free_conn(cs);
            if (server->num_conns > 0) server->num_conns--;
            continue;
        } else {
            uint64_t idle_rem = eff_idle_ns - elapsed;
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
                if (server->num_conns > 0) server->num_conns--;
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

        uint64_t expiry = ngtcp2_conn_get_expiry(cs->conn);
        if (expiry != UINT64_MAX) {
            if (expiry <= now) {
                if (ngtcp2_conn_handle_expiry(cs->conn, now) != 0) {
                    *pcs = cs->next;
                    server_free_conn(cs);
                    if (server->num_conns > 0) server->num_conns--;
                    continue;
                }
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

    server->next_drive_ts = now + min_timeout_ns;
    int t_ms = (int)(min_timeout_ns / 1000000ULL);
    if (t_ms < QUIC_SERVER_DRIVE_MIN_TIMEOUT_MS) t_ms = QUIC_SERVER_DRIVE_MIN_TIMEOUT_MS;
    if (t_ms > QUIC_SERVER_DRIVE_MAX_TIMEOUT_MS) t_ms = QUIC_SERVER_DRIVE_MAX_TIMEOUT_MS;
    if (out_timeout_ms) *out_timeout_ms = t_ms;
    return 0;
}

void polardns_quic_server_set_max_conns(
    polardns_quic_server_t *server,
    size_t max_conns
) {
    if (!server) return;
    server->max_conns = (max_conns > 0) ? max_conns : SERVER_DEFAULT_MAX_CONNS;
}

void polardns_quic_server_set_limits(
    polardns_quic_server_t *server,
    uint64_t max_conn_window,
    uint64_t max_stream_window,
    uint64_t max_streams_bidi,
    uint64_t max_header_list_size
) {
    if (!server) return;
    if (max_conn_window > 0) server->max_conn_window = max_conn_window;
    if (max_stream_window > 0) server->max_stream_window = max_stream_window;
    if (max_streams_bidi > 0) server->max_streams_bidi = max_streams_bidi;
    if (max_header_list_size > 0) server->max_header_list_size = max_header_list_size;
}

void polardns_quic_server_set_doh_path(
    polardns_quic_server_t *server,
    const char *doh_path
) {
    if (!server || !doh_path || !doh_path[0]) return;
    size_t len = strlen(doh_path);
    if (len >= sizeof(server->doh_path)) return;
    memcpy(server->doh_path, doh_path, len + 1);
    server->doh_path_len = len;
}
