// Thin mbedtls 2.28 TLS1.2 client shim (blocking connect, poll-timeout reads).
#include <3ds.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include "mbedtls/ssl.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"

// Two independent connections share the DRBG and CA: slot 0 = websocket (and one-shot HTTPS), slot 1 = CDN download.
typedef struct { mbedtls_ssl_context ssl; mbedtls_ssl_config conf; int fd, up, timeout; } conn_t;
static mbedtls_ctr_drbg_context drbg; static mbedtls_x509_crt ca;
static conn_t C[2] = { { .fd = -1, .timeout = -1 }, { .fd = -1, .timeout = -1 } };
static int inited = 0; static char err[160];

const char *ts_err(void) { return err; }
static int fail(const char *w, int r) {
	char b[100]; mbedtls_strerror(r, b, sizeof b);
	snprintf(err, sizeof err, "%s: -0x%X %s", w, -r, b); return -1;
}
static int rng(void *p, unsigned char *o, size_t n) { (void)p; return PS_GenerateRandomBytes(o, n); }
static int snd(void *c, const unsigned char *b, size_t n) { conn_t *k = c; int r = send(k->fd, b, n, 0); return r < 0 ? MBEDTLS_ERR_NET_SEND_FAILED : r; }
static int rcv(void *c, unsigned char *b, size_t n) {
	conn_t *k = c;
	if (k->timeout >= 0) { struct pollfd p = { k->fd, POLLIN, 0 }; if (poll(&p, 1, k->timeout) <= 0) return MBEDTLS_ERR_SSL_WANT_READ; }
	int r = recv(k->fd, b, n, 0); return r < 0 ? MBEDTLS_ERR_NET_RECV_FAILED : r;
}

void tc_close(int h) {
	conn_t *k = &C[h];
	if (k->up) { mbedtls_ssl_close_notify(&k->ssl); mbedtls_ssl_free(&k->ssl); mbedtls_ssl_config_free(&k->conf); k->up = 0; }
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
	if ((r = getaddrinfo(host, "443", &hints, &ai))) { snprintf(err, sizeof err, "DNS failed (%d)", r); return -1; }
	k->fd = socket(AF_INET, SOCK_STREAM, 0);
	if (k->fd < 0 || connect(k->fd, ai->ai_addr, ai->ai_addrlen) < 0) { freeaddrinfo(ai); snprintf(err, sizeof err, "TCP connect failed"); tc_close(h); return -1; }
	freeaddrinfo(ai);
	mbedtls_ssl_init(&k->ssl); mbedtls_ssl_config_init(&k->conf);
	// ECDHE-RSA only: otherwise chat.signal.org serves an Ed25519 leaf mbedtls can't verify. Same for the CDNs; Signal's private CA is the only trust root.
	static const int suites[] = { MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, 0 };
	mbedtls_ssl_config_defaults(&k->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
	mbedtls_ssl_conf_min_version(&k->conf, 3, 3);
	mbedtls_ssl_conf_ciphersuites(&k->conf, suites);
	mbedtls_ssl_conf_authmode(&k->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_ca_chain(&k->conf, &ca, NULL);
	mbedtls_ssl_conf_rng(&k->conf, mbedtls_ctr_drbg_random, &drbg);
	mbedtls_ssl_setup(&k->ssl, &k->conf); mbedtls_ssl_set_hostname(&k->ssl, host);
	mbedtls_ssl_set_bio(&k->ssl, k, snd, rcv, NULL);
	k->up = 1; k->timeout = -1;
	while ((r = mbedtls_ssl_handshake(&k->ssl)) == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE);
	if (r) { fail("TLS handshake", r); tc_close(h); return -1; }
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
