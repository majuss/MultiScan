#include "CResolver.h"

#include <arpa/inet.h>
#include <resolv.h>
#include <string.h>

int multiscan_ipv4_nameservers(uint32_t *out, int max) {
    struct __res_state state;
    memset(&state, 0, sizeof(state));
    if (res_ninit(&state) != 0) return 0;
    union res_sockaddr_union servers[MAXNS];
    int total = res_getservers(&state, servers, MAXNS);
    int count = 0;
    for (int i = 0; i < total && count < max; i++) {
        if (servers[i].sin.sin_family == AF_INET) out[count++] = servers[i].sin.sin_addr.s_addr;
    }
    res_ndestroy(&state);
    return count;
}
