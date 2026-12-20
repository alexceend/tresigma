// Thin mbedtls 2.28 TLS1.2 client shim (deadline-bounded connect + handshake, poll-timeout reads).
// DNS (getaddrinfo) is the one step that still has no timeout: libctru gives no async resolver.
#include <3ds.h>
/* set by the UI thread (net.rs pump) from aptMainLoop(): connect threads must not call libctru's APT loop themselves */
volatile int ts_abort = 0;
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include "mbedtls/ssl.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha1.h"
#include <arpa/inet.h>
#ifdef TS_TLS_TEST
#include "tls_test.h"
#endif

// Two independent connections share the DRBG and CA: slot 0 = websocket (and one-shot HTTPS), slot 1 = CDN download.
typedef struct { mbedtls_ssl_context ssl; mbedtls_ssl_config conf; int fd, up, timeout; } conn_t;
static mbedtls_ctr_drbg_context drbg; static mbedtls_x509_crt ca;
static conn_t C[2] = { { .fd = -1, .timeout = -1 }, { .fd = -1, .timeout = -1 } };
#define CONNECT_MS 10000
#define HANDSHAKE_MS 15000
#ifdef TS_TLS_TEST
#define TS_FREEAI(a) do { if ((a) != &tai) freeaddrinfo(a); } while (0)
#else
#define TS_FREEAI(a) freeaddrinfo(a)
#endif
static int inited = 0; static char err[160];

const char *ts_err(void) { return err; }
static int fail(const char *w, int r) {
	char b[100]; mbedtls_strerror(r, b, sizeof b);
	snprintf(err, sizeof err, "%s: -0x%X %s", w, -r, b); return -1;
}
static int rng(void *p, unsigned char *o, size_t n) { (void)p; return PS_GenerateRandomBytes(o, n); }
static int snd(void *c, const unsigned char *b, size_t n) { conn_t *k = c; { struct pollfd p = { k->fd, POLLOUT, 0 }; if (poll(&p, 1, 20000) <= 0) return MBEDTLS_ERR_NET_SEND_FAILED; } /* a stalled wifi must not block the only thread forever */ int r = send(k->fd, b, n, 0); return r < 0 ? MBEDTLS_ERR_NET_SEND_FAILED : r; }
static int rcv(void *c, unsigned char *b, size_t n) {
	conn_t *k = c;
	if (k->timeout >= 0) { struct pollfd p = { k->fd, POLLIN, 0 }; if (poll(&p, 1, k->timeout) <= 0) return MBEDTLS_ERR_SSL_WANT_READ; }
	int r = recv(k->fd, b, n, 0); return r < 0 ? MBEDTLS_ERR_NET_RECV_FAILED : r;
}

void tc_close(int h) {
	conn_t *k = &C[h];
	if (k->up) { if (k->ssl.state == MBEDTLS_SSL_HANDSHAKE_OVER) mbedtls_ssl_close_notify(&k->ssl); mbedtls_ssl_free(&k->ssl); mbedtls_ssl_config_free(&k->conf); k->up = 0; }
	if (k->fd >= 0) { close(k->fd); k->fd = -1; }
}

int tc_connect(int h, const char *host, const unsigned char *cader, unsigned calen) {
	int r; conn_t *k = &C[h]; tc_close(h);
	if (!inited) {
		psInit(); mbedtls_ctr_drbg_init(&drbg); mbedtls_x509_crt_init(&ca);
		if ((r = mbedtls_ctr_drbg_seed(&drbg, rng, NULL, (const unsigned char*)"3sigma", 6))) return fail("drbg", r);
		if ((r = mbedtls_x509_crt_parse_der(&ca, cader, calen))) return fail("ca", r);
		inited = 1;
	}
	struct addrinfo hints = {0}, *ai; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
#ifdef TS_TLS_TEST
	struct sockaddr_in tsa; struct addrinfo tai = {0}; unsigned tcal = 0; unsigned char *tca = ts_test_ca(&tcal);
	if (tca) { mbedtls_x509_crt_free(&ca); mbedtls_x509_crt_init(&ca); if (mbedtls_x509_crt_parse_der(&ca, tca, tcal)) return fail("test ca", -1); }
	if (ts_test_addr(&tsa)) { tai.ai_addr = (struct sockaddr *)&tsa; tai.ai_addrlen = sizeof tsa; ai = &tai; r = 0; } else
#endif
	if ((r = getaddrinfo(host, "443", &hints, &ai))) { snprintf(err, sizeof err, "DNS failed (%d)", r); return -1; }
	k->fd = socket(AF_INET, SOCK_STREAM, 0);
	if (k->fd < 0) { TS_FREEAI(ai); snprintf(err, sizeof err, "socket failed"); return -1; }
	// non-blocking connect bounded by CONNECT_MS: a black-holed network must not freeze the (single-threaded) UI for minutes
	int fl = fcntl(k->fd, F_GETFL, 0); fcntl(k->fd, F_SETFL, fl | O_NONBLOCK);
	r = connect(k->fd, ai->ai_addr, ai->ai_addrlen);
	TS_FREEAI(ai);
	int e0 = errno, pr = 0, rev = 0;
	if (r < 0 && (e0 == EINPROGRESS || e0 == EAGAIN || e0 == EWOULDBLOCK)) {
		// libctru's getsockopt(SO_ERROR) is unreliable: decide from poll's revents (POLLOUT without POLLERR/POLLHUP = connected)
		struct pollfd p = { k->fd, POLLOUT, 0 }; u64 cend = osGetTime() + CONNECT_MS;
		do { p.revents = 0; pr = poll(&p, 1, 200); if (pr == 0 && ts_abort) { snprintf(err, sizeof err, "exiting"); tc_close(h); return -1; } } while (pr == 0 && osGetTime() < cend); // 200 ms slices: HOME stays answerable
		rev = p.revents;
		r = (pr == 1 && (rev & POLLOUT) && !(rev & (POLLERR | POLLHUP | POLLNVAL))) ? 0 : -1;
	}
	if (r < 0) { snprintf(err, sizeof err, "TCP connect failed or timed out (errno %d poll %d rev 0x%x)", e0, pr, rev); tc_close(h); return -1; }
	fcntl(k->fd, F_SETFL, fl);
#ifdef TS_TLS_TEST
	int a0 = ts_arena();
#endif
	mbedtls_ssl_init(&k->ssl); mbedtls_ssl_config_init(&k->conf); k->up = 1;
	// ECDHE-RSA only: otherwise chat.signal.org serves an Ed25519 leaf mbedtls can't verify. Same for the CDNs; Signal's private CA is the only trust root.
	static const int suites[] = { MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, 0 };
	// Explicit certificate profile: SHA-256+ only, RSA >= 2048 (default profile still allows SHA-1 and 1024-bit keys), NIST P-256/384 for EC.
	static const mbedtls_x509_crt_profile prof = {
		MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA256) | MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA384) | MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA512),
		MBEDTLS_X509_ID_FLAG(MBEDTLS_PK_RSA) | MBEDTLS_X509_ID_FLAG(MBEDTLS_PK_ECKEY) | MBEDTLS_X509_ID_FLAG(MBEDTLS_PK_ECDSA),
		MBEDTLS_X509_ID_FLAG(MBEDTLS_ECP_DP_SECP256R1) | MBEDTLS_X509_ID_FLAG(MBEDTLS_ECP_DP_SECP384R1),
		2048 };
	if (strlen(host) > 253) { snprintf(err, sizeof err, "hostname too long"); tc_close(h); return -1; }
	if ((r = mbedtls_ssl_config_defaults(&k->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT))) { fail("tls config", r); tc_close(h); return -1; }
	mbedtls_ssl_conf_min_version(&k->conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
	mbedtls_ssl_conf_ciphersuites(&k->conf, suites);
	mbedtls_ssl_conf_authmode(&k->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_cert_profile(&k->conf, &prof);
	mbedtls_ssl_conf_ca_chain(&k->conf, &ca, NULL);
	mbedtls_ssl_conf_rng(&k->conf, mbedtls_ctr_drbg_random, &drbg);
	// fail closed: if the name cannot be set, mbedtls 2.x would verify the chain without checking the host name
	if ((r = mbedtls_ssl_setup(&k->ssl, &k->conf))) { fail("tls setup", r); tc_close(h); return -1; }
	if ((r = mbedtls_ssl_set_hostname(&k->ssl, host))) { fail("tls hostname", r); tc_close(h); return -1; }
	mbedtls_ssl_set_bio(&k->ssl, k, snd, rcv, NULL);
	// handshake bounded by HANDSHAKE_MS: rcv polls in 200 ms slices (WANT_READ) and we check the deadline between slices
	k->timeout = 200;
	u64 t0 = osGetTime(), end = t0 + HANDSHAKE_MS;
	while ((r = mbedtls_ssl_handshake(&k->ssl)) == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
		if (osGetTime() > end) { snprintf(err, sizeof err, "TLS handshake timed out"); tc_close(h); return -1; }
		if (ts_abort) { snprintf(err, sizeof err, "exiting"); tc_close(h); return -1; }
	}
	if (r) { fail("TLS handshake", r);
#ifdef TS_TLS_TEST
		ts_tlog("mbedtls %s FAIL %s", host, err);
#endif
		tc_close(h); return -1; }
	// belt and braces: VERIFY_REQUIRED already aborts on failure, but never hand out a connection without a verified peer certificate
	if (mbedtls_ssl_get_peer_cert(&k->ssl) == NULL || mbedtls_ssl_get_verify_result(&k->ssl) != 0) { snprintf(err, sizeof err, "TLS peer not verified"); tc_close(h); return -1; }
#ifdef TS_TLS_TEST
	ts_tlog("mbedtls %s OK %s %s peer-key=%s handshake=%llums heap-arena-delta=%dK", host, mbedtls_ssl_get_version(&k->ssl), mbedtls_ssl_get_ciphersuite(&k->ssl), mbedtls_pk_get_name(&mbedtls_ssl_get_peer_cert(&k->ssl)->pk), (unsigned long long)(osGetTime() - t0), (ts_arena() - a0) / 1024);
#endif
	k->timeout = -1;
	return 0;
}

// returns bytes read, 0 on timeout, -1 on error/closed
int tc_read(int h, unsigned char *b, int n, int timeout_ms) {
	conn_t *k = &C[h];
	k->timeout = (mbedtls_ssl_get_bytes_avail(&k->ssl) > 0) ? -1 : timeout_ms;
	int r = mbedtls_ssl_read(&k->ssl, b, n);
	if (r == MBEDTLS_ERR_SSL_WANT_READ) return 0;
	if (r <= 0) { if (r == 0 || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) snprintf(err, sizeof err, "connection closed"); else fail("read", r); return -1; }
	return r;
}
int tc_write(int h, const unsigned char *b, int n) {
	conn_t *k = &C[h]; int off = 0;
	while (off < n) {
		int r = mbedtls_ssl_write(&k->ssl, b + off, n - off);
		if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ) continue;
		if (r < 0) return fail("write", r);
		off += r;
	}
	return 0;
}
// Slot 0 keeps the original names.
void ts_close(void) { tc_close(0); }
int ts_connect(const char *host, const unsigned char *cader, unsigned calen) { return tc_connect(0, host, cader, calen); }
int ts_read(unsigned char *b, int n, int timeout_ms) { return tc_read(0, b, n, timeout_ms); }
int ts_write(const unsigned char *b, int n) { return tc_write(0, b, n); }

// SHA-1 for the RFC 6455 Sec-WebSocket-Accept check (not used for any security property beyond that handshake echo).
int ts_sha1(const unsigned char *b, unsigned n, unsigned char out[20]) { return mbedtls_sha1_ret(b, n, out); }
