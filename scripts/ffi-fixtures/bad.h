/* Fixture: the C side of the historical bug (the faad2 wrapper took a `long`). */
void *g_aac_open_adts(const unsigned char *d, long len, unsigned *rate, unsigned *ch);
int g_aac_decode(void *p, const unsigned char *d, unsigned len, short *out, int cap, unsigned *used);
