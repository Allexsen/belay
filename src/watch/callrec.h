/*
 *  The recorder of one command's connections (watch-access AC-6, AC-8,
 *  AC-10, AC-11). `belay hook call --scope DIR -- COMMAND...` runs COMMAND
 *  under it; the Claude Code adapter puts it before each Bash command.
 *
 *  Three processes: the one the agent waits for, which only passes signals on
 *  and the command's status back; the recorder, in a session of its own, kept
 *  until the last process of the command is gone, since a connection it does
 *  not answer fails; and the command, in the agent's own process group.
 *
 *  A seccomp filter stops connect, a sendto with an address, and a recvfrom
 *  that asks for one (a DNS answer's), and lets every one of them go on. It
 *  needs no_new_privs: sudo does not work below it.
 */
#ifndef BELAY_WATCH_CALLREC_H
#define BELAY_WATCH_CALLREC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Whether this system can: a notified filter whose stops only a fatal signal
 * ends (Linux 5.19: on an older one a signal could fail a connect). */
bool callrec_here(void);

/* Runs all[cmd..] and does not come back: exits, or dies, as it did. When it
 * cannot be recorded it is run all the same, and the call's files say so.
 * `all`: this process's own arguments, `n` of them, the command last. */
_Noreturn void callrec_run(const char *scope, const char *session, char **all, int n, int cmd);

/* `calls/`'s name for a session: 8 bytes of a hash, in hex. */
void callrec_session(const char *session, char out[17]);

/* The names a DNS answer gives addresses (4 or 16 bytes), for tests too:
 * fn for each A and AAAA record, with the name that was asked. */
typedef void (*dns_fn)(void *ctx, const char *name, const uint8_t *addr, size_t len);
void dns_answers(const uint8_t *p, size_t n, dns_fn fn, void *ctx);

#endif
