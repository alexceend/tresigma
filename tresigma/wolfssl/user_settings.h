/* wolfSSL 5.9.4 build settings for tresigma (Nintendo 3DS, ARM11 armv6k, newlib). TLS 1.2 + 1.3 client only, no session tickets/cache. */
#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_DEV_RANDOM
#define WOLFSSL_USER_IO
#define NO_SESSION_CACHE
/* big math: portable 32-bit single-precision; 4096 needed to verify Signal's RSA-4096-class roots */
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_SP_SMALL
#define WOLFSSL_SP_4096
#define SP_WORD_SIZE 32
#define WOLFSSL_TLS13
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_EXTENDED_MASTER
#define HAVE_ENCRYPT_THEN_MAC
#define HAVE_SNI
#define HAVE_ECC
#define ECC_TIMING_RESISTANT
#define HAVE_CURVE25519
#define HAVE_ED25519
#define HAVE_ED25519_VERIFY
#define HAVE_ED25519_KEY_IMPORT
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define HAVE_AESGCM
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_HKDF
#define WOLFSSL_AES_128
#define WOLFSSL_AES_256
#define WOLFSSL_AES_DIRECT
#define HAVE_AES_ECB
#define WOLFSSL_ASN_TEMPLATE
/* certificate floor, like the mbedtls profile: RSA >= 2048 bits, EC >= 256 bits */
#define RSA_MIN_SIZE 2048
#define ECC_MIN_KEY_SZ 256
#define KEEP_PEER_CERT
#define OPENSSL_EXTRA_X509_SMALL
#define WOLFSSL_CERT_EXT
#define NO_DSA
#define NO_DH
#define NO_RC4
#define NO_MD4
#define NO_DES3
#define NO_PSK
#define NO_OLD_TLS
#define NO_PWDBASED
#define WC_RSA_PSS
#define WC_RSA_BLINDING
/* entropy: the same PS_GenerateRandomBytes shim the mbedtls build seeds its DRBG from (defined in tls_wolf.c) */
#define CUSTOM_RAND_TYPE unsigned int
int ctr_rand_gen_block(unsigned char *out, unsigned int sz);
#define CUSTOM_RAND_GENERATE_SEED(out, sz) ctr_rand_gen_block((out),(sz))
#endif
