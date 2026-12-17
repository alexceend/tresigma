// C side of the benchmark: libopus enc/dec loops, mbedtls SRTP-style packet crypto, tick counter.
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <3ds.h>
#include "opus.h"
#include "mbedtls/gcm.h"
#include "mbedtls/aes.h"
#include "mbedtls/md.h"

uint64_t ob_ticks(void) { return svcGetSystemTick(); }  // 268111856 Hz

// Pure ALU loop, 2 instr/iter: calibrates ticks-per-instruction of the emulator.
void ob_loop(uint32_t n) { __asm__ volatile("1: subs %0,%0,#1\n bne 1b" : "+r"(n) : : "cc"); }

#define MAXF 160
static OpusEncoder *enc; static OpusDecoder *dec;
static unsigned char pk[MAXF][1300]; static int pl[MAXF];
static int fs_, fsamp, dsamp; static int modes[3]; // SILK/hybrid/CELT frame counts

int ob_init(int rate, int drate, int bitrate, int cplx, int fms, int *esz, int *dsz) {
    int e; fs_ = rate; fsamp = rate * fms / 1000; dsamp = drate * fms / 1000;
    *esz = opus_encoder_get_size(1); *dsz = opus_decoder_get_size(1);
    enc = opus_encoder_create(rate, 1, OPUS_APPLICATION_VOIP, &e); if (e) return e;
    dec = opus_decoder_create(drate, 1, &e); if (e) return e;
    opus_encoder_ctl(enc, OPUS_SET_BITRATE(bitrate));
    opus_encoder_ctl(enc, OPUS_SET_COMPLEXITY(cplx));
    opus_encoder_ctl(enc, OPUS_SET_VBR(0));          // RingRTC default: CBR
    opus_encoder_ctl(enc, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
    opus_encoder_ctl(enc, OPUS_SET_DTX(0));          // off so the bench never skips frames
    opus_encoder_ctl(enc, OPUS_SET_INBAND_FEC(1));
    opus_encoder_ctl(enc, OPUS_SET_PACKET_LOSS_PERC(5));
    opus_decoder_ctl(dec, OPUS_SET_COMPLEXITY(0));   // RingRTC AudioDecoderConfig default
    return 0;
}
int ob_fsamp(void) { return fsamp; }
int ob_modes(int i) { return modes[i]; }
int ob_encode(const short *pcm, int nf) {
    int tot = 0; modes[0] = modes[1] = modes[2] = 0;
    for (int i = 0; i < nf; i++) { pl[i] = opus_encode(enc, pcm + i * fsamp, fsamp, pk[i], 1300); if (pl[i] < 0) return pl[i]; tot += pl[i]; int c = pk[i][0] >> 3; modes[c < 12 ? 0 : c < 16 ? 1 : 2]++; }
    return tot;
}
// plc_every>0: every Nth packet is "lost" and concealed (PLC) instead of decoded.
int ob_decode(int nf, int plc_every, short *out) {
    int sum = 0;
    for (int i = 0; i < nf; i++) {
        int lost = plc_every && (i % plc_every == plc_every - 1);
        int r = opus_decode(dec, lost ? NULL : pk[i], lost ? 0 : pl[i], out, lost ? dsamp : dsamp * 3, 0);
        if (r < 0) return r; sum += out[r / 2];
    }
    return sum;
}
void ob_free(void) { opus_encoder_destroy(enc); opus_decoder_destroy(dec); }

// --- SRTP-style per-packet crypto: 12-byte RTP header as AAD/auth, `len` payload bytes, n packets.
int ob_gcm(int keybits, int len, int n) {
    unsigned char key[32] = {1}, iv[12] = {2}, hdr[12] = {3}, buf[1300] = {4}, tag[16];
    mbedtls_gcm_context c; mbedtls_gcm_init(&c);
    if (mbedtls_gcm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, keybits)) return -1;
    for (int i = 0; i < n; i++) { iv[11] = (unsigned char)i; hdr[3] = (unsigned char)i;
        if (mbedtls_gcm_crypt_and_tag(&c, MBEDTLS_GCM_ENCRYPT, len, iv, 12, hdr, 12, buf, buf, 16, tag)) return -2; }
    mbedtls_gcm_free(&c); return buf[0] ^ tag[0];
}
// AES-128-CM + HMAC-SHA1-80 (RFC 3711 default suite, what RingRTC does NOT use).
int ob_cm_sha1(int len, int n) {
    unsigned char key[16] = {1}, ctr[16] = {2}, sc[16], hdr[12] = {3}, buf[1300] = {4}, mac[20], hk[20] = {5};
    mbedtls_aes_context a; mbedtls_aes_init(&a); mbedtls_aes_setkey_enc(&a, key, 128);
    const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    mbedtls_md_context_t m; mbedtls_md_init(&m); mbedtls_md_setup(&m, mi, 1); mbedtls_md_hmac_starts(&m, hk, 20);
    for (int i = 0; i < n; i++) { size_t off = 0; ctr[15] = 0; memset(sc, 0, 16);
        mbedtls_aes_crypt_ctr(&a, len, &off, ctr, sc, buf, buf);
        mbedtls_md_hmac_reset(&m); mbedtls_md_hmac_update(&m, hdr, 12); mbedtls_md_hmac_update(&m, buf, len);
        mbedtls_md_hmac_update(&m, (unsigned char *)&i, 4); mbedtls_md_hmac_finish(&m, mac); }
    mbedtls_md_free(&m); mbedtls_aes_free(&a); return mac[0] ^ buf[0];
}

// Cache-miss calibration: 3 instr/iter, one new 32-byte line per iter over `bytes` (real HW pays DRAM latency).
void ob_memloop(volatile unsigned char *buf, uint32_t n) {
    uint32_t t; __asm__ volatile("1: ldr %1,[%0],#32\n subs %2,%2,#1\n bne 1b" : "+r"(buf), "=&r"(t), "+r"(n) : : "cc", "memory");
}
