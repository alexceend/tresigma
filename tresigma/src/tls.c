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

static mbedtls_ctr_drbg_context drbg; static mbedtls_x509_crt ca;
static mbedtls_ssl_context ssl; static mbedtls_ssl_config conf;
static int fd = -1, up = 0, inited = 0; static char err[160];
static int cur_timeout = -1;

const char *ts_err(void) { return err; }
static int fail(const char *w, int r) {
	char b[100]; mbedtls_strerror(r, b, sizeof b);
	snprintf(err, sizeof err, "%s: -0x%X %s", w, -r, b); return -1;
}
static int rng(void *p, unsigned char *o, size_t n) { (void)p; return PS_GenerateRandomBytes(o, n); }
static int snd(void *c, const unsigned char *b, size_t n) { (void)c; int r = send(fd, b, n, 0); return r < 0 ? MBEDTLS_ERR_NET_SEND_FAILED : r; }
static int rcv(void *c, unsigned char *b, size_t n) {
	(void)c;
	if (cur_timeout >= 0) { struct pollfd p = { fd, POLLIN, 0 }; if (poll(&p, 1, cur_timeout) <= 0) return MBEDTLS_ERR_SSL_WANT_READ; }
	int r = recv(fd, b, n, 0); return r < 0 ? MBEDTLS_ERR_NET_RECV_FAILED : r;
}

void ts_close(void) {
	if (up) { mbedtls_ssl_close_notify(&ssl); mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf); up = 0; }
	if (fd >= 0) { close(fd); fd = -1; }
}

int ts_connect(const char *host, const unsigned char *cader, unsigned calen) {
	int r; ts_close();
	if (!inited) {
		psInit(); mbedtls_ctr_drbg_init(&drbg); mbedtls_x509_crt_init(&ca);
		if ((r = mbedtls_ctr_drbg_seed(&drbg, rng, NULL, (const unsigned char*)"3sigma", 6))) return fail("drbg", r);
		if ((r = mbedtls_x509_crt_parse_der(&ca, cader, calen))) return fail("ca", r);
		inited = 1;
	}
	struct addrinfo hints = {0}, *ai; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
	if ((r = getaddrinfo(host, "443", &hints, &ai))) { snprintf(err, sizeof err, "DNS failed (%d)", r); return -1; }
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0 || connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) { freeaddrinfo(ai); snprintf(err, sizeof err, "TCP connect failed"); ts_close(); return -1; }
	freeaddrinfo(ai);
	mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
	// ECDHE-RSA only: otherwise chat.signal.org serves an Ed25519 leaf mbedtls can't verify.
	static const int suites[] = { MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, 0 };
	mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
	mbedtls_ssl_conf_min_version(&conf, 3, 3);
	mbedtls_ssl_conf_ciphersuites(&conf, suites);
	mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
	mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
	mbedtls_ssl_setup(&ssl, &conf); mbedtls_ssl_set_hostname(&ssl, host);
	mbedtls_ssl_set_bio(&ssl, NULL, snd, rcv, NULL);
	up = 1; cur_timeout = -1;
	while ((r = mbedtls_ssl_handshake(&ssl)) == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE);
	if (r) { fail("TLS handshake", r); ts_close(); return -1; }
	return 0;
}

// returns bytes read, 0 on timeout, -1 on error/closed
int ts_read(unsigned char *b, int n, int timeout_ms) {
	cur_timeout = (mbedtls_ssl_get_bytes_avail(&ssl) > 0) ? -1 : timeout_ms;
	int r = mbedtls_ssl_read(&ssl, b, n);
	if (r == MBEDTLS_ERR_SSL_WANT_READ) return 0;
	if (r <= 0) { if (r == 0 || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) snprintf(err, sizeof err, "connection closed"); else fail("read", r); return -1; }
	return r;
}
int ts_write(const unsigned char *b, int n) {
	int off = 0;
	while (off < n) {
		int r = mbedtls_ssl_write(&ssl, b + off, n - off);
		if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ) continue;
		if (r < 0) return fail("write", r);
		off += r;
	}
	return 0;
}
