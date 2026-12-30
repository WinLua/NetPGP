#pragma once
#ifndef NETPGP_NATIVE_CONFIG_H
#define NETPGP_NATIVE_CONFIG_H
#include <fcntl.h>
#include <io.h>
#ifndef MIN
#define MIN(a,b) ((a)<(b)?(a):(b))
#endif
#ifndef MAX
#define MAX(a,b) ((a)>(b)?(a):(b))
#endif
#include <stdint.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <winsock2.h>
#include <windows.h>
#define HAVE_STDINT_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_UNISTD_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_SYS_STAT_H 1
#define HAVE_OPENSSL 1


#define HAVE_GETOPT_H 1
#define __UNCONST(p) ((void *)(uintptr_t)(const void *)(p))
static inline struct tm *netpgp_gmtime_r(const time_t *t, struct tm *r) { return gmtime_s(r,t)==0 ? r : NULL; }
#define gmtime_r netpgp_gmtime_r
#define HAVE_OPENSSL_AES_H 1
#define HAVE_OPENSSL_ASN1_H 1
#define HAVE_OPENSSL_ASN1T_H 1
#define HAVE_OPENSSL_BIO_H 1
#define HAVE_OPENSSL_BLOWFISH_H 1
#define HAVE_OPENSSL_BN_H 1
#define HAVE_OPENSSL_BUFFER_H 1
#define HAVE_OPENSSL_CAMELLIA_H 1
#define HAVE_OPENSSL_CAST_H 1
#define HAVE_OPENSSL_CHACHA_H 1
#define HAVE_OPENSSL_CMAC_H 1
#define HAVE_OPENSSL_CMS_H 1
#define HAVE_OPENSSL_COMP_H 1
#define HAVE_OPENSSL_CONF_API_H 1
#define HAVE_OPENSSL_CONF_H 1
#define HAVE_OPENSSL_CRYPTO_H 1
#define HAVE_OPENSSL_CT_H 1
#define HAVE_OPENSSL_CTERR_H 1
#define HAVE_OPENSSL_CURVE25519_H 1
#define HAVE_OPENSSL_DES_H 1
#define HAVE_OPENSSL_DH_H 1
#define HAVE_OPENSSL_DSA_H 1
#define HAVE_OPENSSL_DSO_H 1
#define HAVE_OPENSSL_DTLS1_H 1
#define HAVE_OPENSSL_EC_H 1
#define HAVE_OPENSSL_ECDH_H 1
#define HAVE_OPENSSL_ECDSA_H 1
#define HAVE_OPENSSL_ENGINE_H 1
#define HAVE_OPENSSL_ERR_H 1
#define HAVE_OPENSSL_EVP_H 1
#define HAVE_OPENSSL_GOST_H 1
#define HAVE_OPENSSL_HKDF_H 1
#define HAVE_OPENSSL_HMAC_H 1
#define HAVE_OPENSSL_IDEA_H 1
#define HAVE_OPENSSL_KDF_H 1
#define HAVE_OPENSSL_LHASH_H 1
#define HAVE_OPENSSL_MD4_H 1
#define HAVE_OPENSSL_MD5_H 1
#define HAVE_OPENSSL_MODES_H 1
#define HAVE_OPENSSL_OBJ_MAC_H 1
#define HAVE_OPENSSL_OBJECTS_H 1
#define HAVE_OPENSSL_OCSP_H 1
#define HAVE_OPENSSL_OPENSSLCONF_H 1
#define HAVE_OPENSSL_OPENSSLFEATURES_H 1
#define HAVE_OPENSSL_OPENSSLV_H 1
#define HAVE_OPENSSL_OSSL_TYP_H 1
#define HAVE_OPENSSL_PEM_H 1
#define HAVE_OPENSSL_PEM2_H 1
#define HAVE_OPENSSL_PKCS12_H 1
#define HAVE_OPENSSL_PKCS7_H 1
#define HAVE_OPENSSL_POLY1305_H 1
#define HAVE_OPENSSL_RAND_H 1
#define HAVE_OPENSSL_RC2_H 1
#define HAVE_OPENSSL_RC4_H 1
#define HAVE_OPENSSL_RIPEMD_H 1
#define HAVE_OPENSSL_RSA_H 1
#define HAVE_OPENSSL_SAFESTACK_H 1
#define HAVE_OPENSSL_SHA_H 1
#define HAVE_OPENSSL_SM3_H 1
#define HAVE_OPENSSL_SM4_H 1
#define HAVE_OPENSSL_SRTP_H 1
#define HAVE_OPENSSL_SSL_H 1
#define HAVE_OPENSSL_SSL2_H 1
#define HAVE_OPENSSL_SSL23_H 1
#define HAVE_OPENSSL_SSL3_H 1
#define HAVE_OPENSSL_STACK_H 1
#define HAVE_OPENSSL_TLS1_H 1
#define HAVE_OPENSSL_TS_H 1
#define HAVE_OPENSSL_TXT_DB_H 1
#define HAVE_OPENSSL_UI_COMPAT_H 1
#define HAVE_OPENSSL_UI_H 1
#define HAVE_OPENSSL_WHRLPOOL_H 1
#define HAVE_OPENSSL_X509_VERIFY_H 1
#define HAVE_OPENSSL_X509_VFY_H 1
#define HAVE_OPENSSL_X509_H 1
#define HAVE_OPENSSL_X509V3_H 1

#endif
#define HAVE_ZLIB_H 1
#define PCRE2_STATIC 1
#define PACKAGE_VERSION "native-test"
#define PACKAGE_BUGREPORT "NetBSD"
#include <stdarg.h>
#include <conio.h>
static inline int asprintf(char **out, const char *fmt, ...) {
  va_list a; va_start(a,fmt); int n=vsnprintf(NULL,0,fmt,a); va_end(a);
  if(n<0 || !(*out=malloc((size_t)n+1))) return -1;
  va_start(a,fmt); vsnprintf(*out,(size_t)n+1,fmt,a); va_end(a); return n;
}
static inline char *netpgp_getpass(const char *prompt) {
  static char buf[1024]; size_t i=0; fputs(prompt,stderr);
  for(int c; (c=_getch())!='\r' && c!='\n' && c!=EOF;) {
    if(c==8) { if(i) --i; } else if(i+1<sizeof(buf)) buf[i++]=(char)c;
  }
  buf[i]=0; fputc('\n',stderr); return buf;
}
#define getpass netpgp_getpass

#define HAVE_SYS_MMAN_H 1
#include <direct.h>
#define mkdir(path, mode) _mkdir(path)

static inline int netpgp_daemon(int nochdir, int noclose) {
  (void)nochdir; (void)noclose; return -1;
}
#define daemon netpgp_daemon

#include <errno.h>
