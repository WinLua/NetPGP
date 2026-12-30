/*-
 * Copyright (c) 2009,2010 The NetBSD Foundation, Inc.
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

#include <sys/types.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/select.h>

#include <netinet/in.h>

#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netpgp.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "hkpd.h"

#ifdef _WIN32
#define hkpd_recv(sock, buf, count) recv(sock, buf, count, 0)
#define hkpd_send(sock, buf, count) send(sock, buf, count, 0)
#else
#define hkpd_recv(sock, buf, count) read(sock, buf, count)
#define hkpd_send(sock, buf, count) write(sock, buf, count)
#endif

void
hkpd_sock_close(hkpd_socket_t sock)
{
	if (sock != HKPD_INVALID_SOCKET) {
#ifdef _WIN32
		(void) closesocket(sock);
#else
		(void) close(sock);
#endif
	}
}

/* make the string have %xx -> %c */
static size_t
frompercent(char *in, size_t insize, char *out, size_t outsize)
{
	size_t incc = 0;
	size_t outcc = 0;

	while (incc < insize && outcc + 1 < outsize) {
		char c = in[incc++];

		if (c == '%' && insize - incc >= 2 &&
		    isxdigit((unsigned char)in[incc]) &&
		    isxdigit((unsigned char)in[incc + 1])) {
			char hex[3] = { in[incc], in[incc + 1], '\0' };
			c = (char)strtoul(hex, NULL, 16);
			incc += 2;
		}
		out[outcc++] = c;
	}
	out[outcc] = 0x0;
	return outcc;
}

#define HKP_HTTP_LEVEL	"HTTP/1.0"
#define HKP_NAME	"hkpd"
#define HKP_MIME_GET	"application/pgp-keys"
#define HKP_MIME_INDEX	"text/plain"
#define HKP_MACHREAD	"info:1:1\r\n"

#define HKP_SUCCESS	200
#define HKP_NOT_FOUND	404

/* make into html */
static int
htmlify(char *buf, size_t size, const int code, const int get, const char *title, const char *out, const char *body)
{
	return snprintf(buf, size,
		"%s %d %s\r\n"
		"Server: %s/%d\r\n"
		"Content-type: %s\r\n"
		"\r\n"
		"%s"
		"%s",
		HKP_HTTP_LEVEL, code, (code == HKP_SUCCESS) ? "OK" : "not found",
		HKP_NAME, HKPD_VERSION,
		(get) ? HKP_MIME_GET : HKP_MIME_INDEX,
		(get || strcmp(out, "mr") != 0) ? "" : HKP_MACHREAD,
		body);
}

/* send the response now */
static int
response(hkpd_socket_t sock, const int code, const char *search, const int get, char *buf, int cc, const char *out)
{
	char	outbuf[1024 * 512];
	char	item[BUFSIZ];
	int	tot;
	int	wc;
	int	n;

	if (buf == NULL) {
		(void) snprintf(item, sizeof(item),
			"Error handling request: No keys found for '%s'\r\n", search);
		n = htmlify(outbuf, sizeof(outbuf), code, get,
			"Error handling request\r\n",
			out,
			item);
	} else {
		(void) snprintf(item, sizeof(item), "Search results for '%s'", search);
		n = htmlify(outbuf, sizeof(outbuf), code, get,
			item,
			out,
			buf);
	}
	if (n < 0 || (size_t)n >= sizeof(outbuf)) {
		return 0;
	}
	for (tot = 0; tot < n; tot += wc) {
		wc = (int)hkpd_send(sock, &outbuf[tot], n - tot);
		if (wc <= 0) {
			return 0;
		}
	}
	return 1;
}

/* Bind and listen before reporting that the server is ready. */
hkpd_socket_t
hkpd_sock_bind(const char *hostname, const int port, const int fam)
{
	struct addrinfo hints, *addresses, *address;
	hkpd_socket_t sock = HKPD_INVALID_SOCKET;
	char portstr[16];
	const int on = 1;
#ifdef _WIN32
	const int bind_option = SO_EXCLUSIVEADDRUSE;
#else
	const int bind_option = SO_REUSEADDR;
#endif

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = fam == 4 ? AF_INET : AF_INET6;
	hints.ai_socktype = SOCK_STREAM;
	(void) snprintf(portstr, sizeof(portstr), "%d", port);
	if (getaddrinfo(hostname, portstr, &hints, &addresses) != 0) {
		return HKPD_INVALID_SOCKET;
	}
	for (address = addresses; address; address = address->ai_next) {
		sock = socket(address->ai_family, address->ai_socktype,
		    address->ai_protocol);
		if (sock == HKPD_INVALID_SOCKET) {
			continue;
		}
		if (setsockopt(sock, SOL_SOCKET, bind_option, (const char *)&on,
		    sizeof(on)) == 0 &&
		    bind(sock, address->ai_addr, address->ai_addrlen) == 0 &&
		    listen(sock, 32) == 0) {
			break;
		}
		hkpd_sock_close(sock);
		sock = HKPD_INVALID_SOCKET;
	}
	freeaddrinfo(addresses);
	return sock;
}

static int
hkpd_loop(netpgp_t *netpgp, hkpd_socket_t sock4, hkpd_socket_t sock6,
	int (*stopping)(void *), void *stop_arg)
{
	regmatch_t		searchmatches[10];
	regmatch_t		opmatches[10];
	regmatch_t		fmtmatch[3];
	regex_t			searchterm;
	regex_t			fmtterm;
	regex_t			opterm;
	regex_t			get;
	fd_set			sockets;
	char			search[BUFSIZ];
	char			buf[BUFSIZ];
	char			*cp;
	char			fmt[10];
	hkpd_socket_t		newsock;
	hkpd_socket_t		sock;
	int			code;
	int			ok;
	int			cc;
	int			n;
	int			status = EXIT_SUCCESS;
	int			nfds = 0;
	const size_t		request_capacity = sizeof(buf) - 1;

/* GET /pks/lookup?search=agc%40netbsd.org&op=index&options=mr HTTP/1.1\n */
#define HTTPGET		"GET /pks/lookup\\?"
#define OPTERM		"op=([a-zA-Z]+)"
#define SEARCHTERM	"search=([^ \t&]+)"
#define FMT		"options=(mr|json)"

	(void) regcomp(&get, HTTPGET, REG_EXTENDED);
	(void) regcomp(&opterm, OPTERM, REG_EXTENDED);
	(void) regcomp(&searchterm, SEARCHTERM, REG_EXTENDED);
	(void) regcomp(&fmtterm, FMT, REG_EXTENDED);
#ifndef _WIN32
	nfds = (sock4 > sock6 ? sock4 : sock6) + 1;
#endif
	while (stopping == NULL || !stopping(stop_arg)) {
		struct timeval interval = { 0, 200000 };

		/* find out which socket we have data on */
		FD_ZERO(&sockets);
		if (sock4 != HKPD_INVALID_SOCKET) {
			FD_SET(sock4, &sockets);
		}
		if (sock6 != HKPD_INVALID_SOCKET) {
			FD_SET(sock6, &sockets);
		}
		n = select(nfds, &sockets, NULL, NULL, stopping ? &interval : NULL);
		if (n < 0) {
#ifndef _WIN32
			if (errno == EINTR) {
				continue;
			}
#endif
			(void) fprintf(stderr, "bad select call\n");
			status = EXIT_FAILURE;
			break;
		}
		if (n == 0 || (stopping && stopping(stop_arg))) {
			continue;
		}
		sock = (sock4 != HKPD_INVALID_SOCKET && FD_ISSET(sock4, &sockets)) ? sock4 : sock6;
		/* read data from socket */
		newsock = accept(sock, NULL, NULL);
		if (newsock == HKPD_INVALID_SOCKET) {
			continue;
		}
#ifdef _WIN32
		if (stopping) {
			const DWORD timeout = 500;

			if (setsockopt(newsock, SOL_SOCKET, SO_RCVTIMEO,
			    (const char *)&timeout, sizeof(timeout)) < 0 ||
			    setsockopt(newsock, SOL_SOCKET, SO_SNDTIMEO,
			    (const char *)&timeout, sizeof(timeout)) < 0) {
				hkpd_sock_close(newsock);
				continue;
			}
		}
#endif
		cc = (int)hkpd_recv(newsock, buf, request_capacity);
		if (cc <= 0) {
			hkpd_sock_close(newsock);
			continue;
		}
		buf[cc] = '\0';
		/* parse the request */
		ok = 1;
		if (regexec(&get, buf, 10, opmatches, 0) != 0) {
			(void) fprintf(stderr, "not a valid get request\n");
			ok = 0;
		}
		if (ok && regexec(&opterm, buf, 10, opmatches, 0) != 0) {
			(void) fprintf(stderr, "no operation in request\n");
			ok = 0;
		}
		if (ok && regexec(&fmtterm, buf, 3, fmtmatch, 0) == 0) {
			(void) snprintf(fmt, sizeof(fmt), "%.*s",
				(int)(fmtmatch[1].rm_eo - fmtmatch[1].rm_so),
				&buf[(int)fmtmatch[1].rm_so]);
		} else {
			fmt[0] = 0x0;
		}
		if (ok && regexec(&searchterm, buf, 10, searchmatches, 0) != 0) {
			(void) fprintf(stderr, "no search term in request\n");
			ok = 0;
		}
		if (!ok) {
			hkpd_sock_close(newsock);
			continue;
		}
		/* convert from %2f to / etc */
		n = frompercent(&buf[searchmatches[1].rm_so],
			(int)(searchmatches[1].rm_eo - searchmatches[1].rm_so),
			search,
			sizeof(search));
		code = HKP_NOT_FOUND;
		cc = 0;
		cp = NULL;
		if (strncmp(&buf[opmatches[1].rm_so], "vindex", 6) == 0) {
			cc = 0;
			netpgp_setvar(netpgp, "subkey sigs", "yes");
			if (strcmp(fmt, "json") == 0) {
				if (netpgp_match_keys_json(netpgp, &cp, search, "human", 1)) {
					cc = strlen(cp);
					code = HKP_SUCCESS;
				}
			} else if ((cp = netpgp_get_key(netpgp, search, fmt)) != NULL) {
				cc = strlen(cp);
				code = HKP_SUCCESS;
			}
			response(newsock, code, search, 0, cp, cc, fmt);
			netpgp_unsetvar(netpgp, "subkey sigs");
		} else if (strncmp(&buf[opmatches[1].rm_so], "index", 5) == 0) {
			cc = 0;
			netpgp_unsetvar(netpgp, "subkey sigs");
			if (strcmp(fmt, "json") == 0) {
				if (netpgp_match_keys_json(netpgp, &cp, search, "human", 0)) {
					cc = strlen(cp);
					code = HKP_SUCCESS;
				}
			} else if ((cp = netpgp_get_key(netpgp, search, fmt)) != NULL) {
				cc = strlen(cp);
				code = HKP_SUCCESS;
			}
			response(newsock, code, search, 0, cp, cc, fmt);
		} else if (strncmp(&buf[opmatches[1].rm_so], "get", 3) == 0) {
			if ((cp = netpgp_export_key(netpgp, search)) != NULL) {
				cc = strlen(cp);
				code = HKP_SUCCESS;
			}
			response(newsock, code, search, 1, cp, cc, fmt);
		}
		free(cp);
		hkpd_sock_close(newsock);
	}
	regfree(&fmtterm);
	regfree(&searchterm);
	regfree(&opterm);
	regfree(&get);
	return status;
}

int
hkpd(netpgp_t *netpgp, hkpd_socket_t sock4, hkpd_socket_t sock6)
{
	return hkpd_loop(netpgp, sock4, sock6, NULL, NULL);
}

#ifdef _WIN32
static int
hkpd_stopping(void *event)
{
	return WaitForSingleObject(event, 0) != WAIT_TIMEOUT;
}

int
hkpd_serve_until_stop(netpgp_t *netpgp, hkpd_socket_t socket, HANDLE stop)
{
	return hkpd_loop(netpgp, socket, HKPD_INVALID_SOCKET, hkpd_stopping, stop);
}
#endif
