// Thin C wrappers so Rust never mirrors faad2 / minimp3 structs.
#define MINIMP3_IMPLEMENTATION
#define MINIMP3_ONLY_MP3
#include "minimp3.h"
#include "neaacdec.h"
#include <stdlib.h>

typedef struct { NeAACDecHandle h; } aac_t;

// ADTS: faad parses the header itself. *used = bytes of the first header consumed by init.
void *g_aac_open_adts(const unsigned char *d, long len, unsigned *rate, unsigned *ch) {
  aac_t *a = malloc(sizeof *a); a->h = NeAACDecOpen();
  NeAACDecConfigurationPtr c = NeAACDecGetCurrentConfiguration(a->h);
  c->outputFormat = FAAD_FMT_16BIT; c->downMatrix = 1; NeAACDecSetConfiguration(a->h, c);
  unsigned long sr; unsigned char nc;
  if (NeAACDecInit(a->h, (unsigned char *)d, len, &sr, &nc) < 0) { NeAACDecClose(a->h); free(a); return 0; }
  *rate = sr; *ch = nc; return a;
}
// MP4: AudioSpecificConfig from esds
void *g_aac_open_asc(const unsigned char *asc, unsigned long n, unsigned *rate, unsigned *ch) {
  aac_t *a = malloc(sizeof *a); a->h = NeAACDecOpen();
  NeAACDecConfigurationPtr c = NeAACDecGetCurrentConfiguration(a->h);
  c->outputFormat = FAAD_FMT_16BIT; c->downMatrix = 1; NeAACDecSetConfiguration(a->h, c);
  unsigned long sr; unsigned char nc;
  if (NeAACDecInit2(a->h, (unsigned char *)asc, n, &sr, &nc) < 0) { NeAACDecClose(a->h); free(a); return 0; }
  *rate = sr; *ch = nc; return a;
}
// Decode one frame at d (len bytes available). Returns PCM frames written to out (first channel only) or -1 on error;
// *used = bytes consumed from d.
int g_aac_decode(void *p, const unsigned char *d, unsigned long len, short *out, int cap, unsigned long *used) {
  aac_t *a = p; NeAACDecFrameInfo fi;
  short *o = NeAACDecDecode(a->h, &fi, (unsigned char *)d, len);
  *used = fi.bytesconsumed;
  if (fi.error || !o) return -1;
  int ch = fi.channels ? fi.channels : 1, n = fi.samples / ch; if (n > cap) n = cap;
  for (int i = 0; i < n; i++) out[i] = o[i * ch];
  return n;
}
void g_aac_close(void *p) { aac_t *a = p; NeAACDecClose(a->h); free(a); }

void *g_mp3_open(void) { mp3dec_t *m = malloc(sizeof *m); mp3dec_init(m); return m; }
// out must hold MINIMP3_MAX_SAMPLES_PER_FRAME (1152*2) shorts; returns PCM frames (mono: first channel), 0 if none decoded.
int g_mp3_decode(void *m, const unsigned char *d, int len, short *out, int *used, int *hz) {
  mp3dec_frame_info_t fi; short pcm[MINIMP3_MAX_SAMPLES_PER_FRAME];
  int s = mp3dec_decode_frame(m, d, len, pcm, &fi);
  *used = fi.frame_bytes; *hz = fi.hz;
  for (int i = 0; i < s; i++) out[i] = pcm[i * (fi.channels ? fi.channels : 1)];
  return s;
}
void g_mp3_close(void *m) { free(m); }
