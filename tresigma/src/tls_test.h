// Test-only hooks (compiled in only with TRESIGMA_TLS_TEST=1 at build time; never in release builds).
// Lets the Azahar harness point the TLS shim at a LOCAL server and swap the pinned CA, to exercise failure paths without leaving the machine.
//   sdmc:/3ds/tresigma/tls_test_addr.txt   "127.0.0.1 4433": connect there instead of resolving the host (hostname verification still uses the real host)
//   sdmc:/3ds/tresigma/tls_test_ca.der     replaces the pinned CA
// Every handshake appends one line to sdmc:/3ds/tresigma/tls_log.txt.
#include <stdarg.h>
#include <stdlib.h>
#include <malloc.h>
#define TS_DIR "sdmc:/3ds/tresigma/"
static void ts_tlog(const char *fmt, ...) {
	FILE *f = fopen(TS_DIR "tls_log.txt", "a"); if (!f) return;
	va_list a; va_start(a, fmt); vfprintf(f, fmt, a); va_end(a); fputc('\n', f); fclose(f);
}
static int ts_test_addr(struct sockaddr_in *sa) {
	char b[64]; unsigned port = 0; FILE *f = fopen(TS_DIR "tls_test_addr.txt", "r"); if (!f) return 0;
	int ok = fscanf(f, "%63s %u", b, &port) == 2; fclose(f); if (!ok) return 0;
	memset(sa, 0, sizeof *sa); sa->sin_family = AF_INET; sa->sin_port = htons(port);
	return inet_pton(AF_INET, b, &sa->sin_addr) == 1;
}
static unsigned char *ts_test_ca(unsigned *n) {
	FILE *f = fopen(TS_DIR "tls_test_ca.der", "rb"); if (!f) return NULL;
	static unsigned char buf[4096]; *n = fread(buf, 1, sizeof buf, f); fclose(f); return *n ? buf : NULL;
}
static int ts_arena(void) { return mallinfo().arena; }
