#ifndef BELAY_TEST_RESOURCE_H
#define BELAY_TEST_RESOURCE_H
#include "test_compat.h"
typedef uint64_t rlim_t;
struct rlimit { rlim_t rlim_cur, rlim_max; };
struct rusage { long ru_maxrss; };
#define RLIM_INFINITY (~(rlim_t)0)
#define RLIMIT_FSIZE 1
#define RLIMIT_NOFILE 7
#define RLIMIT_AS 9
#define RUSAGE_SELF 0
#define RUSAGE_CHILDREN (-1)
#define SIGXFSZ 25
#define getrlimit(w, r) ((void)(r), t_none())
#define setrlimit(w, r) ((void)(r), t_none())
#define getrusage(w, r) ((void)(r), t_none())
#endif
