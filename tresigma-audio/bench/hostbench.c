// Native host CPU benchmark of the same C decoders/encoder used on the 3DS. Build: bench/run.sh
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#define MINIMP3_IMPLEMENTATION
#include "minimp3.h"
#include "neaacdec.h"
#include <opus/opus.h>

static double cpu(void){ struct timespec t; clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t); return t.tv_sec+t.tv_nsec*1e-9; }
static uint8_t* rd(const char*p,long*n){ FILE*f=fopen(p,"rb"); if(!f){perror(p);exit(1);} fseek(f,0,SEEK_END); *n=ftell(f); rewind(f); uint8_t*b=malloc(*n); fread(b,1,*n,f); fclose(f); return b; }
#define REP 5
static void rep(const char*name,double secs_audio,double best){ printf("%-22s audio %.2fs  cpu %.4fs  => %.2f ms per audio-second (%.1fx realtime)\n",name,secs_audio,best,best/secs_audio*1000,secs_audio/best); }

int main(int argc,char**argv){
  const char*d=argc>1?argv[1]:"assets"; char p[512]; long n;
  // AAC ADTS
  snprintf(p,sizeof p,"%s/android.aac",d); uint8_t*b=rd(p,&n);
  double best=1e9,secs=0;
  for(int r=0;r<REP;r++){
    NeAACDecHandle h=NeAACDecOpen(); unsigned long sr; unsigned char ch;
    long used=NeAACDecInit(h,b,n,&sr,&ch); long pos=used; unsigned long samples=0; double t0=cpu();
    NeAACDecFrameInfo fi; while(pos<n){ void*o=NeAACDecDecode(h,&fi,b+pos,n-pos); if(fi.error||!fi.bytesconsumed)break; pos+=fi.bytesconsumed; samples+=fi.samples; (void)o; }
    double t=cpu()-t0; if(t<best)best=t; secs=(double)samples/ch/sr; NeAACDecClose(h);
  }
  rep("AAC-LC ADTS 44.1k/32k",secs,best);
  // MP3
  snprintf(p,sizeof p,"%s/desktop.mp3",d); b=rd(p,&n); best=1e9;
  for(int r=0;r<REP;r++){
    static mp3dec_t m; mp3dec_init(&m); mp3dec_frame_info_t fi; short pcm[MINIMP3_MAX_SAMPLES_PER_FRAME]; long pos=0; unsigned long samples=0; int hz=44100; double t0=cpu();
    while(pos<n){ int s=mp3dec_decode_frame(&m,b+pos,n-pos,pcm,&fi); if(!fi.frame_bytes)break; pos+=fi.frame_bytes; samples+=s; if(fi.hz)hz=fi.hz; }
    double t=cpu()-t0; if(t<best)best=t; secs=(double)samples/hz;
  }
  rep("MP3 44.1k/32k (minimp3)",secs,best);
  // Opus decode (16k mono) + keep PCM for encode
  snprintf(p,sizeof p,"%s/voice.opuspk",d); b=rd(p,&n); best=1e9; short*pcm16=malloc(16000*12*2); long np=0;
  for(int r=0;r<REP;r++){
    int e; OpusDecoder*dec=opus_decoder_create(16000,1,&e); long pos=0; np=0; double t0=cpu();
    while(pos+2<=n){ int l=b[pos]|b[pos+1]<<8; pos+=2; int s=opus_decode(dec,b+pos,l,pcm16+np,960,0); if(s<0)break; np+=s; pos+=l; }
    double t=cpu()-t0; if(t<best)best=t; opus_decoder_destroy(dec);
  }
  rep("Opus 24k decode @16k",(double)np/16000,best);
  for(int cx=0;cx<=10;cx+=5){
    best=1e9; for(int r=0;r<REP;r++){ int e; OpusEncoder*enc=opus_encoder_create(16000,1,OPUS_APPLICATION_VOIP,&e); opus_encoder_ctl(enc,OPUS_SET_BITRATE(24000)); opus_encoder_ctl(enc,OPUS_SET_COMPLEXITY(cx)); unsigned char o[400]; double t0=cpu(); for(long i=0;i+320<=np;i+=320) opus_encode(enc,pcm16+i,320,o,sizeof o); double t=cpu()-t0; if(t<best)best=t; opus_encoder_destroy(enc);}
    char nm[64]; snprintf(nm,sizeof nm,"Opus encode 24k cx=%d",cx); rep(nm,(double)np/16000,best);
  }
  return 0;
}
