/* SPDX-License-Identifier: BSD-2-Clause */
#ifdef _WIN32

#include <winsock2.h>
#include <windows.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hkpd.h"
#include "keyring.h"

static char service_name[] = "WinLuaHKPD";
static SERVICE_STATUS_HANDLE status_handle;
static HANDLE stop_event;
static const char *public_keyring;
static int listen_port = 11371;
static DWORD service_error = ERROR_SERVICE_NOT_ACTIVE;

static BOOL
report_status(DWORD state, DWORD error)
{
	SERVICE_STATUS status = {0};

	status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
	status.dwCurrentState = state;
	status.dwWin32ExitCode = error;
	if (state == SERVICE_RUNNING) {
		status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
	} else if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
		status.dwCheckPoint = 1;
		status.dwWaitHint = 5000;
	}
	return SetServiceStatus(status_handle, &status);
}

static DWORD WINAPI
control_handler(DWORD control, DWORD event_type, LPVOID event_data, LPVOID context)
{
	(void)event_type;
	(void)event_data;
	(void)context;
	if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
		(void)report_status(SERVICE_STOP_PENDING, NO_ERROR);
		SetEvent(stop_event);
		return NO_ERROR;
	}
	return control == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

static DWORD
load_public_keyring(netpgp_t *netpgp)
{
	DWORD attrs = GetFileAttributesA(public_keyring);
	char *directory, *separator;
	const pgp_keyring_t *ring;
	unsigned i;
	int configured;

	if (attrs == INVALID_FILE_ATTRIBUTES) {
		return GetLastError();
	}
	if (attrs & FILE_ATTRIBUTE_DIRECTORY) {
		return ERROR_INVALID_DATA;
	}
	directory = strdup(public_keyring);
	if (directory == NULL) {
		return ERROR_OUTOFMEMORY;
	}
	for (separator = directory + strlen(directory); *separator != '/' && *separator != '\\';) {
		--separator;
	}
	if (separator == directory + 2) {
		++separator;
	}
	*separator = '\0';
	/* The keyserver has neither a default signer nor a secret keyring. */
	configured = netpgp_setvar(netpgp, "homedir", directory) &&
	    netpgp_setvar(netpgp, "pubring", public_keyring) &&
	    netpgp_setvar(netpgp, "userid", "");
	free(directory);
	if (!configured) {
		return ERROR_OUTOFMEMORY;
	}
	if (!netpgp_init(netpgp)) {
		return ERROR_INVALID_DATA;
	}
	ring = netpgp->pubring;
	if (ring == NULL || ring->keyc == 0) {
		return ERROR_INVALID_DATA;
	}
	for (i = 0; i < ring->keyc; ++i) {
		if (pgp_is_key_secret(&ring->keys[i])) {
			return ERROR_INVALID_DATA;
		}
	}
	return NO_ERROR;
}

static DWORD
serve(void)
{
	netpgp_t netpgp = {0};
	hkpd_socket_t listener = HKPD_INVALID_SOCKET;
	WSADATA wsa;
	DWORD result = WSAStartup(MAKEWORD(2, 2), &wsa);

	if (result != NO_ERROR) {
		return result;
	}
	result = load_public_keyring(&netpgp);
	if (result == NO_ERROR) {
		listener = hkpd_sock_bind("127.0.0.1", listen_port, 4);
		if (listener == HKPD_INVALID_SOCKET) {
			result = ERROR_OPEN_FAILED;
		} else if (!report_status(SERVICE_RUNNING, NO_ERROR)) {
			result = GetLastError();
		} else if (hkpd_serve_until_stop(&netpgp, listener, stop_event) != EXIT_SUCCESS) {
			result = ERROR_GEN_FAILURE;
		}
	}
	hkpd_sock_close(listener);
	netpgp_end(&netpgp);
	WSACleanup();
	return result;
}

static VOID WINAPI
service_main(DWORD argc, LPSTR *argv)
{
	(void)argc;
	status_handle = RegisterServiceCtrlHandlerExA(argv[0], control_handler, NULL);
	if (status_handle == NULL) {
		service_error = GetLastError();
		return;
	}
	if (!report_status(SERVICE_START_PENDING, NO_ERROR)) {
		service_error = GetLastError();
	} else {
		service_error = serve();
	}
	(void)report_status(SERVICE_STOPPED, service_error);
}

static int
parse_args(int argc, char **argv)
{
	int i, have_port = 0;

	for (i = 0; i + 1 < argc; i += 2) {
		const char *arg = argv[i + 1];

		if (strcmp(argv[i], "--keyring") == 0 && public_keyring == NULL) {
			if (strlen(arg) < 4 || !isalpha((unsigned char)arg[0]) ||
			    arg[1] != ':' || (arg[2] != '/' && arg[2] != '\\')) {
				return 0;
			}
			public_keyring = arg;
		} else if (strcmp(argv[i], "--port") == 0 && !have_port) {
			unsigned long port;
			if (*arg == '\0' || strspn(arg, "0123456789") != strlen(arg)) {
				return 0;
			}
			port = strtoul(arg, NULL, 10);
			if (port == 0 || port > 65535) {
				return 0;
			}
			listen_port = (int)port;
			have_port = 1;
		} else {
			return 0;
		}
	}
	return i == argc && public_keyring != NULL;
}

int
hkpd_service_main(int argc, char **argv)
{
	const char usage[] = "Usage: hkpd --service --keyring <absolute public keyring path> [--port <port>]\n"
	    "Service mode listens on 127.0.0.1 and must be started by Windows Service Control Manager.\n";
	SERVICE_TABLE_ENTRYA table[] = {
		{ service_name, service_main },
		{ NULL, NULL },
	};

	if (argc == 1 && strcmp(argv[0], "--help") == 0) {
		fputs(usage, stdout);
		return EXIT_SUCCESS;
	}
	if (!parse_args(argc, argv)) {
		fputs(usage, stderr);
		return EXIT_FAILURE;
	}
	stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (stop_event == NULL) {
		return EXIT_FAILURE;
	}
	if (!StartServiceCtrlDispatcherA(table)) {
		service_error = GetLastError();
		fprintf(stderr, "hkpd: could not connect to Service Control Manager (%lu)\n",
		    (unsigned long)service_error);
	}
	CloseHandle(stop_event);
	return service_error == NO_ERROR ? EXIT_SUCCESS : EXIT_FAILURE;
}

#endif
