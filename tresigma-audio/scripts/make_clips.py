#!/usr/bin/env python3
"""Synthesize a ~10 s speech-like clip (glottal pulses through moving formants, syllable envelope)
and encode it the way each Signal client does: Android ADTS AAC-LC 44.1k/32k mono, iOS m4a AAC-LC,
Desktop MP3 (lame) mono, plus Ogg-Opus -> raw packet file (u16 len + packet). Needs numpy + ffmpeg."""
import numpy as np, subprocess, struct, os, wave
out = os.path.join(os.path.dirname(__file__), "..", "assets"); os.makedirs(out, exist_ok=True)
sr, dur = 44100, 10.0
n = int(sr * dur); t = np.arange(n) / sr
rng = np.random.default_rng(1)
f0 = 120 + 25 * np.sin(2 * np.pi * 0.35 * t) + 10 * np.sin(2 * np.pi * 3.1 * t)
ph = np.cumsum(f0) / sr
src = np.zeros(n)
for k in range(1, 40):  # band-limited sawtooth-ish glottal source
    src += np.sin(2 * np.pi * k * ph) / k**1.2
vowels = [(700, 1200), (300, 2300), (500, 1500), (350, 800), (600, 1000)]
y = np.zeros(n); seg = int(0.25 * sr); prev = None
def biquad_bp(x, fc, q):
    w = 2 * np.pi * fc / sr; a = np.sin(w) / (2 * q); b0, b2, a0, a1, a2 = a, -a, 1 + a, -2 * np.cos(w), 1 - a
    yy = np.zeros_like(x); x1 = x2 = y1 = y2 = 0.0
    for i, xi in enumerate(x):
        v = (b0 * xi + b2 * x2 - a1 * y1 - a2 * y2) / a0
        x2, x1, y2, y1 = x1, xi, y1, v; yy[i] = v
    return yy
for i in range(0, n - seg, seg):
    f1, f2 = vowels[(i // seg * 7 + 2) % len(vowels)]
    s = src[i:i + seg].copy(); s += 0.05 * rng.standard_normal(seg)
    y[i:i + seg] = biquad_bp(s, f1, 6) + 0.6 * biquad_bp(s, f2, 8)
env = np.clip(np.sin(2 * np.pi * 3.2 * t) * 1.5, 0, 1) * (0.5 + 0.5 * np.sin(2 * np.pi * 0.4 * t + 1) ** 2)
y *= env; y = y / np.abs(y).max() * 0.6
pcm = (y * 32767).astype("<i2")
wav = os.path.join(out, "_src.wav")
with wave.open(wav, "wb") as w: w.setnchannels(1); w.setsampwidth(2); w.setframerate(sr); w.writeframes(pcm.tobytes())
def ff(*a): subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", wav, *a], check=True)
ff("-c:a", "aac", "-b:a", "32k", "-ar", "44100", "-ac", "1", "-f", "adts", f"{out}/android.aac")
ff("-c:a", "aac", "-b:a", "32k", "-ar", "44100", "-ac", "1", "-movflags", "+faststart", f"{out}/ios.m4a")
ff("-c:a", "libmp3lame", "-b:a", "32k", "-ar", "44100", "-ac", "1", f"{out}/desktop.mp3")
ff("-c:a", "libopus", "-b:a", "24k", "-ar", "48000", "-ac", "1", "-application", "voip", "-frame_duration", "20", f"{out}/_c.ogg")
os.remove(wav)
# Ogg page -> opus packets (skip OpusHead/OpusTags)
d = open(f"{out}/_c.ogg", "rb").read(); os.remove(f"{out}/_c.ogg")
pos, pk, cur, pk_idx = 0, [], b"", 0
while pos < len(d):
    assert d[pos:pos + 4] == b"OggS"; nseg = d[pos + 26]; lac = d[pos + 27:pos + 27 + nseg]; pos += 27 + nseg
    for l in lac:
        cur += d[pos:pos + l]; pos += l
        if l < 255:
            pk.append(cur); cur = b""
pk = pk[2:]
with open(f"{out}/voice.opuspk", "wb") as f:
    for p in pk: f.write(struct.pack("<H", len(p)) + p)
print("opus packets", len(pk), {f: os.path.getsize(f"{out}/{f}") for f in os.listdir(out)})
