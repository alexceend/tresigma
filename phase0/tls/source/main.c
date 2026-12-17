// Phase 0b: TLS (mbedtls 2.28, not sslc) from 3DS to Signal hosts.
#include <3ds.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <malloc.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include "mbedtls/ssl.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "signal_ca.h"

static FILE *logf;
#define P(...) do { printf(__VA_ARGS__); if (logf) { fprintf(logf, __VA_ARGS__); fflush(logf);} } while (0)

static int rng(void *p, unsigned char *out, size_t n) { (void)p; return PS_GenerateRandomBytes(out, n); }
static int snd(void *c, const unsigned char *b, size_t n) { int r = send(*(int*)c, b, n, 0); return r < 0 ? MBEDTLS_ERR_NET_SEND_FAILED : r; }
static int rcv(void *c, unsigned char *b, size_t n) { int r = recv(*(int*)c, b, n, 0); return r < 0 ? MBEDTLS_ERR_NET_RECV_FAILED : r; }

static void mem(const char *t) {
	struct mallinfo mi = mallinfo();
	P("  [%s] heap used=%dK linearFree=%luK\n", t, mi.uordblks/1024, (unsigned long)linearSpaceFree()/1024);
}

static void test(const char *host, mbedtls_ctr_drbg_context *drbg, mbedtls_x509_crt *ca) {
	char buf[512]; int ret, fd = -1;
	P("== %s\n", host);
	struct addrinfo hints = {0}, *ai;
	hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
	if ((ret = getaddrinfo(host, "443", &hints, &ai))) { P("  DNS FAIL %d\n", ret); return; }
	P("  DNS ok %s\n", inet_ntoa(((struct sockaddr_in*)ai->ai_addr)->sin_addr));
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) { P("  TCP FAIL\n"); freeaddrinfo(ai); close(fd); return; }
	freeaddrinfo(ai); P("  TCP ok\n");

	mbedtls_ssl_context ssl; mbedtls_ssl_config conf;
	mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
	mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
	mbedtls_ssl_conf_min_version(&conf, 3, 3); // TLS1.2 minimum
	/* chat.signal.org serves an Ed25519 leaf unless only RSA suites are offered */
	static const int rsa_suites[] = {
		MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, 0 };
	mbedtls_ssl_conf_ciphersuites(&conf, rsa_suites);
	mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_ca_chain(&conf, ca, NULL);
	mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, drbg);
	mbedtls_ssl_setup(&ssl, &conf);
	mbedtls_ssl_set_hostname(&ssl, host);
	mbedtls_ssl_set_bio(&ssl, &fd, snd, rcv, NULL);
	while ((ret = mbedtls_ssl_handshake(&ssl)) == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
	if (ret) {
		mbedtls_strerror(ret, buf, sizeof buf);
		P("  HANDSHAKE FAIL -0x%04X %s\n", -ret, buf);
		uint32_t f = mbedtls_ssl_get_verify_result(&ssl);
		if (f && f != 0xFFFFFFFF) { mbedtls_x509_crt_verify_info(buf, sizeof buf, "  ", f); P("%s", buf); }
	} else {
		P("  TLS ok: %s %s\n", mbedtls_ssl_get_version(&ssl), mbedtls_ssl_get_ciphersuite(&ssl));
		uint32_t f = mbedtls_ssl_get_verify_result(&ssl);
		P("  cert verify flags=0x%X (%s)\n", (unsigned)f, f ? "BAD" : "OK, chain to Signal CA");
		mem("after handshake");
		char req[128]; snprintf(req, sizeof req, "GET /v1/config HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host);
		mbedtls_ssl_write(&ssl, (unsigned char*)req, strlen(req));
		int n = mbedtls_ssl_read(&ssl, (unsigned char*)buf, 100);
		if (n > 0) { buf[n] = 0; char *e = strpbrk(buf, "\r\n"); if (e) *e = 0; P("  HTTP: %s\n", buf); } else P("  read ret %d\n", n);
	}
	mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf); close(fd);
}

int main(void) {
	gfxInitDefault(); consoleInit(GFX_TOP, NULL);
	psInit();
	logf = fopen("sdmc:/tls_log.txt", "w");
	u32 *buf = memalign(0x1000, 0x100000);
	Result r = socInit(buf, 0x100000);
	P("socInit: 0x%08lX\n", r);
	mem("start");
	mbedtls_ctr_drbg_context drbg; mbedtls_ctr_drbg_init(&drbg);
	mbedtls_ctr_drbg_seed(&drbg, rng, NULL, (const unsigned char*)"3sigma", 6);
	mbedtls_x509_crt ca; mbedtls_x509_crt_init(&ca);
	P("CA parse: %d\n", mbedtls_x509_crt_parse_der(&ca, signal_ca_der, signal_ca_der_len));
	time_t t = time(NULL); P("clock: %s", ctime(&t));
	if (r == 0) {
		test("storage.signal.org", &drbg, &ca);
		test("cdn.signal.org", &drbg, &ca);
		test("chat.signal.org", &drbg, &ca);
	}
	mem("end"); P("DONE - press START\n");
	while (aptMainLoop()) {
		hidScanInput(); if (hidKeysDown() & KEY_START) break;
		gfxFlushBuffers(); gfxSwapBuffers(); gspWaitForVBlank();
	}
	socExit(); psExit(); gfxExit(); return 0;
}
