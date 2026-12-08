#ifndef MULTISCAN_CRESOLVER_H
#define MULTISCAN_CRESOLVER_H

#include <stdint.h>

/// Writes up to `max` IPv4 name servers of the system resolver configuration
/// (network byte order) into `out` and returns how many were written.
/// Used where SystemConfiguration is unavailable (iOS).
int multiscan_ipv4_nameservers(uint32_t *out, int max);

#endif
