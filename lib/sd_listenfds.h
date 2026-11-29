/* $Id$ */
/*
 * systemd LISTEN_FDS helper. No libsystemd dependency.
 * Copyright (C) 2026 racoon2 contributors. Same BSD license as libracoon.
 */
#ifndef _RC_SD_LISTENFDS_H
#define _RC_SD_LISTENFDS_H

#define RC_LISTEN_FDS_START	3

/* Number of fds passed by systemd, or 0 if not socket-activated. */
int rc_listenfds(void);

/* Strict decimal parse of LISTEN_PID/LISTEN_FDS (exported for tests):
 * 1 and *valp set on success, 0 and *valp untouched otherwise. */
int rc_parse_act_meta(const char *, int *);

/*
 * Consume one inherited fd matching family + socktype.
 * port_host is host-order UDP/TCP port; 0 matches any (unix).
 * Stream sockets must be listening.  Returns fd, or -1 with errno ENOENT
 * if none is suitable (first match, no address check).
 */
int rc_take_listenfd(int family, int socktype, int port_host);

/*
 * SA-03: consume the inherited fd that serves *want: same family, type
 * and (inet) port; exact address preferred, else a wildcard-bound socket,
 * never one bound to another specific address.  AF_UNIX prefers the same
 * path, else any listening unix socket.  -1 / ENOENT when none fits.
 */
struct sockaddr;
int rc_take_listenfd_addr(const struct sockaddr *want, int socktype);

#endif
