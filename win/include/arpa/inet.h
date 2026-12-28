/* Addresses as text and back (win/names.c); no socket is opened by belay. */
#ifndef BELAY_WIN_INET_H
#define BELAY_WIN_INET_H
#include "belay_win.h"
#define AF_INET 2
#define AF_INET6 23
#define INET6_ADDRSTRLEN 46
typedef int socklen_t;
struct in_addr { uint32_t s_addr; };
struct in6_addr { uint8_t s6_addr[16]; };
static inline int w_in6_zero(const struct in6_addr *a, int n) { for (int i = 0; i < n; i++) if (a->s6_addr[i] != 0) return 0; return 1; }
#define IN6_IS_ADDR_UNSPECIFIED(a) (w_in6_zero(a, 16))
#define IN6_IS_ADDR_LOOPBACK(a) (w_in6_zero(a, 15) && (a)->s6_addr[15] == 1)
#define IN6_IS_ADDR_V4MAPPED(a) (w_in6_zero(a, 10) && (a)->s6_addr[10] == 0xff && (a)->s6_addr[11] == 0xff)
int inet_pton(int family, const char *text, void *out);
const char *inet_ntop(int family, const void *addr, char *out, socklen_t n);
#endif
