// wolfSSL TLS1.2/1.3 client shim: same ts_*/tc_* interface as tls.c (selected by the `tls-wolfssl` cargo feature).
// Verifies Ed25519, RSA and ECDSA leaf certificates; Signal's private CA is the only trust root; hostname is checked; no session tickets.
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
#include <arpa/inet.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/sha.h>
#ifdef TS_TLS_TEST
#include <wolfssl/wolfcrypt/asn.h>
#endif
#ifdef TS_TLS_TEST
#include "tls_test.h"
#endif

// Two independent connections share the CTX (and so the CA): slot 0 = websocket (and one-shot HTTPS), slot 1 = CDN download.
typedef struct { WOLFSSL *ssl; int fd, timeout; } conn_t;
static WOLFSSL_CTX *ctx;
static conn_t C[2] = { { .fd = -1, .timeout = -1 }, { .fd = -1, .timeout = -1 } };
#define CONNECT_MS 10000
#define HANDSHAKE_MS 15000
static int inited = 0; static char err[160];

const char *ts_err(void) { return err; }
// r is a wolfSSL/wolfCrypt error code (negative); the hints name the failures a user can act on
static int fail(const char *w, int r) {
	char b[WOLFSSL_MAX_ERROR_SZ];
	const char *hint = r == ASN_BEFORE_DATE_E || r == ASN_AFTER_DATE_E ? " (certificate date: is the console clock correct?)"
		: r == DOMAIN_NAME_MISMATCH ? " (hostname does not match the certificate)"
		: r == ASN_NO_SIGNER_E || r == ASN_SELF_SIGNED_E ? " (certificate not signed by the pinned Signal CA)" : "";
	snprintf(err, sizeof err, "%s: %d %s%s", w, r, wolfSSL_ERR_error_string(r, b), hint); return -1;
}
// entropy for wolfSSL's DRBG seed: the same libctru PS shim tls.c seeds mbedtls from
int ctr_rand_gen_block(unsigned char *out, unsigned int sz) { return PS_GenerateRandomBytes(out, sz) ? -1 : 0; }

static int snd(WOLFSSL *s, char *b, int n, void *c) { (void)s; conn_t *k = c; { struct pollfd p = { k->fd, POLLOUT, 0 }; if (poll(&p, 1, 20000) <= 0) return WOLFSSL_CBIO_ERR_GENERAL; } /* a stalled wifi must not block the only thread forever */ int r = send(k->fd, b, n, 0); return r < 0 ? WOLFSSL_CBIO_ERR_GENERAL : r; }
static int rcv(WOLFSSL *s, char *b, int n, void *c) {
	(void)s; conn_t *k = c;
	if (k->timeout >= 0) { struct pollfd p = { k->fd, POLLIN, 0 }; if (poll(&p, 1, k->timeout) <= 0) return WOLFSSL_CBIO_ERR_WANT_READ; }
	int r = recv(k->fd, b, n, 0); return r == 0 ? WOLFSSL_CBIO_ERR_CONN_CLOSE : r < 0 ? WOLFSSL_CBIO_ERR_GENERAL : r;
}

void tc_close(int h) {
	conn_t *k = &C[h];
	if (k->ssl) { if (wolfSSL_is_init_finished(k->ssl)) wolfSSL_shutdown(k->ssl); /* close_notify only, does not wait for the peer */ wolfSSL_free(k->ssl); k->ssl = NULL; }
	if (k->fd >= 0) { close(k->fd); k->fd = -1; }
}

#ifdef TS_TLS_TEST
#define TS_FREEAI(a) do { if ((a) != &tai) freeaddrinfo(a); } while (0)
#else
#define TS_FREEAI(a) freeaddrinfo(a)
#endif
int tc_connect(int h, const char *host, const unsigned char *cader, unsigned calen) {
	int r; conn_t *k = &C[h]; tc_close(h);
#ifdef TS_TLS_TEST
	unsigned tcal = 0; unsigned char *tca = ts_test_ca(&tcal);
	if (tca) { cader = tca; calen = tcal; if (ctx) { wolfSSL_CTX_free(ctx); ctx = NULL; inited = 0; } }
#endif
	if (!inited) {
		psInit(); wolfSSL_Init();
		if (!(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()))) { snprintf(err, sizeof err, "tls ctx"); return -1; }
		wolfSSL_CTX_SetIOSend(ctx, snd); wolfSSL_CTX_SetIORecv(ctx, rcv);
		// TLS 1.2 minimum; 1.3 is negotiated when the server offers it
		if ((r = wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_TLSV1_2)) != WOLFSSL_SUCCESS) { fail("tls min version", r); goto ctx_fail; }
		if ((r = wolfSSL_CTX_load_verify_buffer(ctx, cader, calen, WOLFSSL_FILETYPE_ASN1)) != WOLFSSL_SUCCESS) { fail("ca", r); goto ctx_fail; }
		wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);  // no verify callback: any chain/date/name failure aborts the handshake
		inited = 1;
		goto ctx_ok;
	ctx_fail:
		wolfSSL_CTX_free(ctx); ctx = NULL; return -1;
	}
ctx_ok:;
	struct addrinfo hints = {0}, *ai; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
#ifdef TS_TLS_TEST
	struct sockaddr_in tsa; struct addrinfo tai = {0};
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
	if (strlen(host) > 253) { snprintf(err, sizeof err, "hostname too long"); tc_close(h); return -1; }
#ifdef TS_TLS_TEST
	int a0 = ts_arena();
#endif
	if (!(k->ssl = wolfSSL_new(ctx))) { snprintf(err, sizeof err, "tls setup"); tc_close(h); return -1; }
	wolfSSL_SetIOReadCtx(k->ssl, k); wolfSSL_SetIOWriteCtx(k->ssl, k);
	// fail closed: if the SNI or the name to verify cannot be set, never go on to verify the chain without checking the host name
	if ((r = wolfSSL_UseSNI(k->ssl, WOLFSSL_SNI_HOST_NAME, host, strlen(host))) != WOLFSSL_SUCCESS) { fail("tls sni", r); tc_close(h); return -1; }
	if ((r = wolfSSL_check_domain_name(k->ssl, host)) != WOLFSSL_SUCCESS) { fail("tls hostname", r); tc_close(h); return -1; }
	// handshake bounded by HANDSHAKE_MS: rcv polls in 200 ms slices (WANT_READ) and we check the deadline between slices
	k->timeout = 200;
	u64 t0 = osGetTime(), end = t0 + HANDSHAKE_MS;
	int e;
	while ((r = wolfSSL_connect(k->ssl)) != WOLFSSL_SUCCESS && ((e = wolfSSL_get_error(k->ssl, r)) == WOLFSSL_ERROR_WANT_READ || e == WOLFSSL_ERROR_WANT_WRITE)) {
		if (osGetTime() > end) { snprintf(err, sizeof err, "TLS handshake timed out"); tc_close(h); return -1; }
		if (ts_abort) { snprintf(err, sizeof err, "exiting"); tc_close(h); return -1; }
	}
	if (r != WOLFSSL_SUCCESS) {
		fail("TLS handshake", wolfSSL_get_error(k->ssl, r));
#ifdef TS_TLS_TEST
		ts_tlog("wolfssl %s FAIL %s", host, err);
#endif
		tc_close(h); return -1;
	}
	// belt and braces: VERIFY_PEER already aborts on failure, but never hand out a connection without a verified peer certificate
	WOLFSSL_X509 *peer = wolfSSL_get_peer_certificate(k->ssl);
	if (!peer) { snprintf(err, sizeof err, "TLS peer not verified"); tc_close(h); return -1; }
#ifdef TS_TLS_TEST
	int kt = wolfSSL_X509_get_pubkey_type(peer);
	ts_tlog("wolfssl %s OK %s %s peer-key=%s handshake=%llums heap-arena-delta=%dK", host, wolfSSL_get_version(k->ssl), wolfSSL_get_cipher(k->ssl), (kt == ED25519k ? "Ed25519" : kt == RSAk ? "RSA" : kt == ECDSAk ? "ECDSA" : "other"), (unsigned long long)(osGetTime() - t0), (ts_arena() - a0) / 1024);
#endif
	wolfSSL_X509_free(peer);
	k->timeout = -1;
	return 0;
}

// returns bytes read, 0 on timeout, -1 on error/closed
int tc_read(int h, unsigned char *b, int n, int timeout_ms) {
	conn_t *k = &C[h];
	if (!k->ssl) { snprintf(err, sizeof err, "not connected"); return -1; }
	k->timeout = (wolfSSL_pending(k->ssl) > 0) ? -1 : timeout_ms;
	int r = wolfSSL_read(k->ssl, b, n);
	if (r > 0) return r;
	int e = wolfSSL_get_error(k->ssl, r);
	if (e == WOLFSSL_ERROR_WANT_READ) return 0;
	if (r == 0 || e == WOLFSSL_ERROR_ZERO_RETURN || e == WOLFSSL_ERROR_SYSCALL) snprintf(err, sizeof err, "connection closed"); else fail("read", e);
	return -1;
}
int tc_write(int h, const unsigned char *b, int n) {
	conn_t *k = &C[h]; int off = 0;
	if (!k->ssl) { snprintf(err, sizeof err, "not connected"); return -1; }
	while (off < n) {
		int r = wolfSSL_write(k->ssl, b + off, n - off);
		if (r <= 0) { int e = wolfSSL_get_error(k->ssl, r); if (e == WOLFSSL_ERROR_WANT_WRITE || e == WOLFSSL_ERROR_WANT_READ) continue; return fail("write", e); }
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
int ts_sha1(const unsigned char *b, unsigned n, unsigned char out[20]) { return wc_ShaHash(b, n, out); }
