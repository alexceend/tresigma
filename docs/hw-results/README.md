# Mediciones en hardware real: Old 3DS (2026-12-17)

Una sola consola, una sola ejecucion de cada programa, ndsp y WiFi sin estresar. Sirve como orientacion, no como cifra definitiva.
Ficheros crudos en `old3ds/`. "emu" = tiempo en Azahar (ciclos de guest, CPI=1); "real" = Old 3DS.

| Medida | emu | real | real/emu |
|---|---|---|---|
| Bucle ALU (calibracion), tick/instr | 1.004 | 2.506 | 2.5 |
| Fallo de cache (3 instr/linea), tick/instr | 1.000 | 15.1 (~45 ticks, ~170 ns por linea) | 15 |
| Opus enc 16k c9 20ms (ms/trama) | 14.28 | 20.68 | 1.45 |
| Opus enc 16k c1 20ms | 3.34 | 5.05 | 1.51 |
| Opus enc 48k c9 60ms | 31.16 | 45.13 | 1.45 |
| Opus dec 16k / 48k 20ms | 0.32 / 1.37 | 0.51 / 2.19 | 1.6 |
| AES-GCM-256 por paquete (60 B / 240 B) | 53 / 158 us | 61 / 182 us | 1.15 |
| AAC-LC decode (ms por s de audio) | 33.2 | 74.7 | 2.25 |
| MP3 decode | 40.4 | 90.2 | 2.23 |
| Opus dec (audio demo) | 40.2 | 71.7 | 1.78 |
| JPEG 4 MP: descifrar 1.5 MB / decodificar | 1626 / 1367 ms | 1840 / 1739 ms | 1.13 / 1.27 |
| PNG 800x480 decodificar | 625 ms | 775 ms | 1.24 |

## Lectura para llamadas (1:1 voz) en Old 3DS
- El factor medido en Opus es ~1.45-1.6x (la estimacion previa era 1.1-2.0x).
- Perfil degradado (16 kHz, c0-1, 16 kbps, 20 ms): enc+dec = 27.7% de un nucleo (medido por el propio benchmark), mas cifrado ~0.4% y si el par envia su perfil por defecto (48 kHz, 60 ms) la decodificacion sube a ~9.4%: total estimado 35-40% + E/S, microfono, remuestreo y UI sin medir.
- Perfil por defecto de Signal (48 kHz c9 60 ms): enc+dec 84-88% solo de codec: NO viable en Old 3DS (confirmado con medida).
- c5 (24 kbps) 64%, c2 55%: demasiado para sostener con E/S.
## Notas de voz
- Decodificar cuesta 7-9% de un nucleo por segundo de audio (AAC 7.5%, MP3 9%): holgado.
- Microfono real: 49279 muestras en 3 s a 16360 Hz, pico 129 (señal real, sala silenciosa).
## Imagenes
- Foto 4 MP (1.5 MB cifrada): ~3.6 s en abrir (1.8 s descifrado en software + 1.7 s decodificacion). El descifrado domina: candidato a hardware AES/SHA.
## No medido
- Audio audible/glitches de ndsp (hay que confirmarlo oyendo), WiFi (latencia/jitter/perdida), coste de IPC de sockets por paquete, otra 3DS (New 3DS), STUN.
