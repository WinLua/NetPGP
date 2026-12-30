#pragma once

#include <winsock2.h>
#include <windows.h>
#include <errno.h>
#include <io.h>
#include <stdint.h>
#include <sys/types.h>

#define PROT_READ 1
#define MAP_SHARED 1
#define MAP_FAILED ((void *)-1)

/* NetPGP only uses read-only, whole-file views. */
static inline void *mmap(void *address, size_t length, int protection, int flags,
                         int fd, off_t offset)
{
    if (address || !length || protection != PROT_READ || flags != MAP_SHARED || offset) {
        errno = EINVAL;
        return MAP_FAILED;
    }
    const intptr_t file = _get_osfhandle(fd);
    if (file == -1) {
        errno = EBADF;
        return MAP_FAILED;
    }
    HANDLE mapping = CreateFileMappingW((HANDLE)file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (mapping) {
        void *view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, length);
        CloseHandle(mapping);
        if (view) return view;
    }
    errno = EIO;
    return MAP_FAILED;
}

static inline int munmap(void *address, size_t length)
{
    (void)length;
    if (UnmapViewOfFile(address)) return 0;
    errno = EINVAL;
    return -1;
}

#define MAP_PRIVATE MAP_SHARED
#define MAP_FILE 0
