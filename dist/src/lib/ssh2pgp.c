/*-
 * Copyright (c) 2009 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Alistair Crooks (agc@NetBSD.org)
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
#include "config.h"

#ifdef HAVE_SYS_CDEFS_H
#include <sys/cdefs.h>
#endif

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/param.h>

#include <netinet/in.h>

#include <arpa/inet.h>

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_LIMITS_H
#include <limits.h>
#endif

#ifdef HAVE_OPENSSL_CAST_H
#include <openssl/cast.h>
#endif

#include <openssl/pem.h>

#include "bufgap.h"

#include "packet-parse.h"
#include "netpgpdefs.h"
#include "netpgpsdk.h"
#include "crypto.h"
#include "netpgpdigest.h"
#include "ssh2pgp.h"

/* Read one length-prefixed field from an OpenSSH public key blob. */
static int
ssh_field(const uint8_t **p, size_t *left, const uint8_t **value, size_t *len)
{
	uint32_t n;

	if (*left < sizeof(n)) {
		return 0;
	}
	memcpy(&n, *p, sizeof(n));
	n = ntohl(n);
	*p += sizeof(n);
	*left -= sizeof(n);
	if (n > *left) {
		return 0;
	}
	*value = *p;
	*len = n;
	*p += n;
	*left -= n;
	return 1;
}

int
pgp_ssh2pubkey(pgp_io_t *io, const char *f, pgp_key_t *key, pgp_hash_alg_t hashtype)
{
	FILE *fp;
	char line[65536], hostname[256], owner[256];
	char *type, *encoded, *comment, *uid;
	uint8_t decoded[sizeof(line)];
	const uint8_t *p, *v;
	size_t left, len, enclen;
	int n, pad = 0, alg, count, i;
	BIGNUM **fields[4];
	pgp_pubkey_t *pubkey = &key->key.seckey.pubkey;

	__PGP_USED(io);
	memset(key, 0, sizeof(*key));
	if ((fp = fopen(f, "rb")) == NULL) {
		return 0;
	}
	if (fgets(line, sizeof(line), fp) == NULL) {
		fclose(fp);
		return 0;
	}
	fclose(fp);

	type = strtok(line, " \t\r\n");
	encoded = strtok(NULL, " \t\r\n");
	comment = strtok(NULL, "\r\n");
	if (type == NULL || encoded == NULL) {
		return 0;
	}
	while (comment && (*comment == ' ' || *comment == '\t')) {
		++comment;
	}
	if (strcmp(type, "ssh-rsa") == 0) {
		alg = PGP_PKA_RSA;
		count = 2;
		fields[0] = &pubkey->key.rsa.e;
		fields[1] = &pubkey->key.rsa.n;
	} else if (strcmp(type, "ssh-dss") == 0 || strcmp(type, "ssh-dsa") == 0) {
		alg = PGP_PKA_DSA;
		count = 4;
		fields[0] = &pubkey->key.dsa.p;
		fields[1] = &pubkey->key.dsa.q;
		fields[2] = &pubkey->key.dsa.g;
		fields[3] = &pubkey->key.dsa.y;
	} else {
		return 0;
	}
	enclen = strlen(encoded);
	if (enclen == 0 || enclen % 4 || enclen > sizeof(decoded)) {
		return 0;
	}
	if (encoded[enclen - 1] == '=') {
		++pad;
	}
	if (encoded[enclen - 2] == '=') {
		++pad;
	}
	n = EVP_DecodeBlock(decoded, (const uint8_t *)encoded, (int)enclen);
	if (n < pad) {
		return 0;
	}
	p = decoded;
	left = (size_t)(n - pad);
	if (!ssh_field(&p, &left, &v, &len) ||
	    len != strlen(type) || memcmp(v, type, len) != 0) {
		return 0;
	}
	pubkey->version = PGP_V4;
	pubkey->birthtime = 0;
	pubkey->alg = alg;
	for (i = 0; i < count; ++i) {
		if (!ssh_field(&p, &left, &v, &len) || len == 0 ||
		    (v[0] & 0x80) != 0 ||
		    (*fields[i] = BN_bin2bn(v, (int)len, NULL)) == NULL ||
		    BN_is_zero(*fields[i])) {
			pgp_pubkey_free(pubkey);
			return 0;
		}
	}
	if (left != 0) {
		pgp_pubkey_free(pubkey);
		return 0;
	}

	if (gethostname(hostname, sizeof(hostname)) != 0) {
		(void) snprintf(hostname, sizeof(hostname), "localhost");
	}
	hostname[sizeof(hostname) - 1] = '\0';
	if (comment && *comment) {
		(void) snprintf(owner, sizeof(owner), "<%.253s>", comment);
	} else {
		(void) snprintf(owner, sizeof(owner), "<root@%.248s>", hostname);
	}
	if (pgp_asprintf(&uid, "%s (%s) %s", hostname, f, owner) < 0) {
		pgp_pubkey_free(pubkey);
		return 0;
	}
	pgp_add_userid(key, (uint8_t *)uid);
	free(uid);
	pgp_keyid(key->sigid, sizeof(key->sigid), pubkey, hashtype);
	pgp_fingerprint(&key->sigfingerprint, pubkey, hashtype);
	return 1;
}

/* convert an ssh (host) seckey to a pgp seckey */
int
pgp_ssh2seckey(pgp_io_t *io, const char *f, pgp_key_t *key, pgp_pubkey_t *pubkey, pgp_hash_alg_t hashtype)
{
	pgp_crypt_t	crypted;
	pgp_hash_t	hash;
	unsigned	done = 0;
	unsigned	i = 0;
	uint8_t		sesskey[CAST_KEY_LENGTH];
	uint8_t		hashed[PGP_SHA1_HASH_SIZE];
	BIGNUM		*tmp;

	memset(key, 0, sizeof(*key));
	__PGP_USED(io);
	/* XXX - check for rsa/dsa */
	if (!openssl_read_pem_seckey(f, key, "ssh-rsa", 0)) {
		return 0;
	}
	if (pgp_get_debug_level(__FILE__)) {
		/*pgp_print_keydata(io, key, "sec", &key->key.seckey.pubkey, 0);*/
		/* XXX */
	}

	if (pubkey->alg != PGP_PKA_RSA ||
	    !key->key.seckey.pubkey.key.rsa.n || !key->key.seckey.pubkey.key.rsa.e ||
	    BN_cmp(key->key.seckey.pubkey.key.rsa.n, pubkey->key.rsa.n) ||
	    BN_cmp(key->key.seckey.pubkey.key.rsa.e, pubkey->key.rsa.e)) {
		fprintf(io->errs, "SSH public and private keys do not match\n");
		BN_free(key->key.seckey.pubkey.key.rsa.n);
		BN_free(key->key.seckey.pubkey.key.rsa.e);
		BN_clear_free(key->key.seckey.key.rsa.d);
		BN_clear_free(key->key.seckey.key.rsa.p);
		BN_clear_free(key->key.seckey.key.rsa.q);
		memset(key, 0, sizeof(*key));
		return 0;
	}
	BN_free(key->key.seckey.pubkey.key.rsa.n);
	BN_free(key->key.seckey.pubkey.key.rsa.e);

	/* let's add some sane defaults */
	(void) memcpy(&key->key.seckey.pubkey, pubkey, sizeof(*pubkey));
	key->key.seckey.s2k_usage = PGP_S2KU_ENCRYPTED_AND_HASHED;
	key->key.seckey.alg = PGP_SA_CAST5;
	key->key.seckey.s2k_specifier = PGP_S2KS_SALTED;
	key->key.seckey.hash_alg = PGP_HASH_SHA1;
	if (key->key.seckey.pubkey.alg == PGP_PKA_RSA) {
		/* openssh and openssl have p and q swapped */
		tmp = key->key.seckey.key.rsa.p;
		key->key.seckey.key.rsa.p = key->key.seckey.key.rsa.q;
		key->key.seckey.key.rsa.q = tmp;
	}
	for (done = 0, i = 0; done < CAST_KEY_LENGTH; i++) {
		unsigned 	j;
		uint8_t		zero = 0;
		int             needed;
		int             size;

		needed = CAST_KEY_LENGTH - done;
		size = MIN(needed, PGP_SHA1_HASH_SIZE);

		pgp_hash_any(&hash, key->key.seckey.hash_alg);
		if (!hash.init(&hash)) {
			(void) fprintf(stderr, "write_seckey_body: bad alloc\n");
			return 0;
		}

		/* preload if iterating  */
		for (j = 0; j < i; j++) {
			/*
			 * Coverity shows a DEADCODE error on this
			 * line. This is expected since the hardcoded
			 * use of SHA1 and CAST5 means that it will
			 * not used. This will change however when
			 * other algorithms are supported.
			 */
			hash.add(&hash, &zero, 1);
		}

		if (key->key.seckey.s2k_specifier == PGP_S2KS_SALTED) {
			hash.add(&hash, key->key.seckey.salt, PGP_SALT_SIZE);
		}
		hash.finish(&hash, hashed);

		/*
		 * if more in hash than is needed by session key, use
		 * the leftmost octets
		 */
		(void) memcpy(&sesskey[i * PGP_SHA1_HASH_SIZE],
				hashed, (unsigned)size);
		done += (unsigned)size;
		if (done > CAST_KEY_LENGTH) {
			(void) fprintf(stderr,
				"write_seckey_body: short add\n");
			return 0;
		}
	}
	pgp_crypt_any(&crypted, key->key.seckey.alg);
	crypted.set_iv(&crypted, key->key.seckey.iv);
	crypted.set_crypt_key(&crypted, sesskey);
	pgp_encrypt_init(&crypted);
	key->key.seckey.pubkey.alg = PGP_PKA_RSA;
	pgp_fingerprint(&key->sigfingerprint, pubkey, hashtype);
	pgp_keyid(key->sigid, sizeof(key->sigid), pubkey, hashtype);
	return 1;
}

/* read a key from the ssh file, and add it to a keyring */
int
pgp_ssh2_readkeys(pgp_io_t *io, pgp_keyring_t *pubring,
		pgp_keyring_t *secring, const char *pubfile,
		const char *secfile, unsigned hashtype)
{
	pgp_key_t		*pubkey;
	pgp_key_t		*seckey;
	pgp_key_t		 key;
	unsigned		 i;

	pubkey = NULL;
	(void) memset(&key, 0x0, sizeof(key));
	if (pubfile) {
		if (pgp_get_debug_level(__FILE__)) {
			(void) fprintf(io->errs, "pgp_ssh2_readkeys: pubfile '%s'\n", pubfile);
		}
		if (!pgp_ssh2pubkey(io, pubfile, &key, (pgp_hash_alg_t)hashtype)) {
			(void) fprintf(io->errs, "pgp_ssh2_readkeys: can't read pubkeys '%s'\n", pubfile);
			return 0;
		}
		EXPAND_ARRAY(pubring, key);
		pubkey = &pubring->keys[pubring->keyc++];
		(void) memcpy(pubkey, &key, sizeof(key));
		pubkey->type = PGP_PTAG_CT_PUBLIC_KEY;
	}
	if (secfile) {
		if (pgp_get_debug_level(__FILE__)) {
			(void) fprintf(io->errs, "pgp_ssh2_readkeys: secfile '%s'\n", secfile);
		}
		if (pubkey == NULL) {
			pubkey = &pubring->keys[0];
		}
		if (!pgp_ssh2seckey(io, secfile, &key, &pubkey->key.pubkey, (pgp_hash_alg_t)hashtype)) {
			(void) fprintf(io->errs, "pgp_ssh2_readkeys: can't read seckeys '%s'\n", secfile);
			return 0;
		}
		EXPAND_ARRAY(secring, key);
		seckey = &secring->keys[secring->keyc++];
		(void) memcpy(seckey, &key, sizeof(key));
		seckey->type = PGP_PTAG_CT_SECRET_KEY;
		for (i = 0; i < pubkey->uidc; ++i) {
			if (!pgp_add_userid(seckey, pubkey->uids[i])) {
				return 0;
			}
		}
	}
	return 1;
}
