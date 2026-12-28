#ifndef BELAY_TEST_SOCKET_H
#define BELAY_TEST_SOCKET_H
#include "test_compat.h"
#define AF_UNIX 1
#define SOCK_STREAM 1
struct sockaddr { unsigned short sa_family; char sa_data[14]; };
#define socket(a, b, c) t_none()
#define bind(a, b, c) ((void)(b), t_none())
#endif
