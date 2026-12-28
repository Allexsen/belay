#ifndef BELAY_TEST_XATTR_H
#define BELAY_TEST_XATTR_H
#include "test_compat.h"
#define setxattr(p, n, v, s, f) ((void)(v), t_none())
#define lsetxattr(p, n, v, s, f) ((void)(v), t_none())
#define lremovexattr(p, n) t_none()
#define removexattr(p, n) t_none()
#define getxattr(p, n, v, s) t_none()
#endif
