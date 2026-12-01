// Shared helpers for the ns-3 fuzz harnesses.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

// Writes the input to a fresh file in $TMPDIR (default /tmp); returns its path ("" on failure).
static inline std::string WriteTempFile(const uint8_t* data, size_t size, const char* suffix = "")
{
    const char* dir = getenv("TMPDIR");
    std::string tmpl = std::string(dir && *dir ? dir : "/tmp") + "/ns3fuzzXXXXXX" + suffix;
    int fd = mkstemps(&tmpl[0], (int)std::string(suffix).size());
    if (fd < 0)
    {
        return "";
    }
    size_t off = 0;
    while (off < size)
    {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0)
        {
            break;
        }
        off += (size_t)w;
    }
    close(fd);
    return tmpl;
}
