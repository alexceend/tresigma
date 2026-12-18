// Console-side TLS harness: links the production shim (tresigma/src/tls.c or tls_wolf.c, built with -DTS_TLS_TEST) and performs ONLY the
// unauthenticated provisioning WebSocket upgrade (GET /v1/websocket/provisioning/ -> 101). No credentials, no REST, no QR. Appends to harness_log.txt (the shim writes its own tls_log.txt).
#include <3ds.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
extern int ts_connect(const char *host, const unsigned char *ca, unsigned calen);
extern int ts_read(unsigned char *b, int n, int timeout_ms);
extern int ts_write(const unsigned char *b, int n);
extern void ts_close(void);
extern const char *ts_err(void);
extern const unsigned char ca_der[]; extern const unsigned ca_der_len;
static FILE *lf;
#define L(...) do { fprintf(lf, __VA_ARGS__); fputc('\n', lf); fflush(lf); } while (0)
int main(void) {
	u32 *sbuf = memalign(0x1000, 0x100000);
	mkdir("sdmc:/3ds", 0777); mkdir("sdmc:/3ds/tresigma", 0777);
	lf = fopen("sdmc:/3ds/tresigma/harness_log.txt", "a");
	Result sr = socInit(sbuf, 0x100000);
	time_t t = time(NULL); L("harness %s start: socInit 0x%lX clock %s", HARNESS_NAME, (unsigned long)sr, ctime(&t));
	for (int i = 0; i < 2 && !sr; i++) {
		struct mallinfo m0 = mallinfo(); u64 t0 = osGetTime();
		int r = ts_connect("chat.signal.org", ca_der, ca_der_len);
		u64 t1 = osGetTime(); struct mallinfo m1 = mallinfo();
		L("run %d: ts_connect=%d (%llu ms total incl. TCP) err='%s' heap used %dK arena %dK -> used %dK arena %dK", i, r, (unsigned long long)(t1 - t0), r ? ts_err() : "", m0.uordblks / 1024, m0.arena / 1024, m1.uordblks / 1024, m1.arena / 1024);
		if (r == 0) {
			static const char req[] = "GET /v1/websocket/provisioning/ HTTP/1.1\r\nHost: chat.signal.org\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nUser-Agent: tresigma-tls-harness\r\n\r\n";
			unsigned char b[512]; int n = 0, g;
			if (ts_write((const unsigned char *)req, sizeof req - 1)) L("write failed: %s", ts_err());
			else { while (n < 400 && (g = ts_read(b + n, sizeof b - 1 - n, 3000)) > 0) { n += g; b[n] = 0; if (strstr((char *)b, "\r\n\r\n")) break; }
				char *e = strpbrk((char *)b, "\r\n"); if (e) *e = 0; L("provisioning upgrade reply (%d bytes): %s", n, n > 0 ? (char *)b : ts_err()); }
			struct mallinfo m2 = mallinfo(); L("after request: heap used %dK arena %dK", m2.uordblks / 1024, m2.arena / 1024);
		}
		ts_close();
	}
	L("harness done");
	fclose(lf);
	for (;;) svcSleepThread(1000000000LL);
}
