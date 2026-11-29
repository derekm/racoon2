/* $Id: rc_net.c,v 1.52 2008/02/06 05:49:40 mk Exp $ */
/*
 * Copyright (C) 2004 WIDE Project.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <sys/types.h>
#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <net/if.h>		/* for in6_ifreq */
#ifdef HAVE_NET_IF_VAR_H
# include <net/if_var.h>		/* for in6_ifreq */
#endif
#include <netinet/in.h>
#ifndef __linux__
# include <netinet6/in6_var.h>		/* for in6_ifreq */
#endif

#ifdef __linux__
# include <ifaddrs.h>
# include <linux/if_addr.h>
#endif

#ifdef HAVE_GETIFADDRS
#include <ifaddrs.h>
#endif
#include <stdlib.h>
#include <unistd.h>
#include <netdb.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>

#include "racoon.h"

static struct rcs_addrmacro *find_addrmacro (const char *);
static void free_addrlist (struct rc_addrlist *);
static struct rc_addrlist *rcs_exmacro_my_ip (const char *);
static struct rc_addrlist *rcs_exmacro_my_ip_ipv6 (const char *);
static struct rc_addrlist *rcs_exmacro_my_ip_ipv6_global (const char *);
static struct rc_addrlist *rcs_exmacro_my_ip_ipv6_linklocal (const char *);
static struct rc_addrlist *rcs_exmacro_my_ip_ipv4 (const char *);
static struct rc_addrlist *rcs_exmacro_my_ip_hoa (const char *);
static struct rc_addrlist *rcs_exmacro_ip_unspecified (const char *);
static struct rc_addrlist *getifaddrlist (int, const char *);
#ifndef HAVE_GETIFADDRS
static int if_maxindex (void);
#endif

static int suitable_ifaddr (const char *, const struct sockaddr *);
static int suitable_ifaddr6 (const char *, const struct sockaddr *);
#ifdef __linux__
static int linux_ifaddr6_tentative (const char *, const struct in6_addr *);
#endif

static struct rcs_addrmacro {
	const char *macro;
	struct rc_addrlist *(*func) (const char *);
} rcs_addrmacro_list [] = {
	{ "MY_IP",			rcs_exmacro_my_ip, },
	{ "MY_IPV6",			rcs_exmacro_my_ip_ipv6, },
	{ "MY_IPV6_GLOBAL",		rcs_exmacro_my_ip_ipv6_global, },
	{ "MY_IPV6_LINKLOCAL",		rcs_exmacro_my_ip_ipv6_linklocal, },
	{ "MY_IPV4",			rcs_exmacro_my_ip_ipv4, },
	{ "MY_HOA",			rcs_exmacro_my_ip_hoa, },
	{ "IP_ANY",			rcs_exmacro_ip_unspecified, },
	{ "IP_RW",			rcs_exmacro_ip_unspecified, },
	{ "IP_UNSPECIFIED",		rcs_exmacro_ip_unspecified, },
};

/*
 * check if the string is the macros
 *
 * HERMES_ADDRESS_MACRO_SOURCE_NOTES AM-03, macro grammar shared with
 * rcs_getaddrlistbymacro(): NAME or NAME%IFNAME, split at the LAST '%'
 * when IFNAME is nonempty; NAME must be exactly a table entry.  So a
 * trailing '%' stays part of NAME, "A%b%c" means NAME "A%b" (no macro),
 * and a string with an embedded NUL byte is never a macro.
 * Returns 1 macro, 0 not a macro, -1 allocation failure (so a caller can
 * tell "literal" from "could not decide").
 */
int
rcs_is_addrmacro(const rc_vchar_t *m)
{
	char *buf, *p;
	struct rcs_addrmacro *mx;

	if (m == NULL || m->v == NULL || memchr(m->v, '\0', m->l) != NULL)
		return 0;
	if ((buf = rc_malloc(m->l + 1)) == NULL)
		return -1;
	memcpy(buf, m->v, m->l);
	buf[m->l] = '\0';

	if ((p = strrchr(buf, '%')) != NULL && *(p + 1) != '\0')
		*p = '\0';
	mx = find_addrmacro(buf);
	rc_free(buf);

	return mx == NULL ? 0 : 1;
}

static int
rcs_is_addr_name(struct rc_addrlist *al, const char *name)
{
	const char *macro;

	if (!al)
		return 0;
	if (al->type != RCT_ADDR_MACRO)
		return 0;

	macro = rc_vmem2str(al->a.vstr);
	if (macro == NULL)
		return 0;	/* scratch ring exhausted (OOM): no match, RB-03 */
	/* exact-name match: the stored macro is a canonical macro name, so
	 * the comparison must not be prefix-based (an "IP_" or empty stored
	 * value would otherwise match IP_RW/IP_ANY) - mirror find_addrmacro. */
	if (strlen(macro) != strlen(name) ||
	    memcmp(macro, name, strlen(name)))
		return 0;

	return 1;
}

int
rcs_is_addr_rw(struct rc_addrlist *al)
{
	return rcs_is_addr_name(al, "IP_RW");
}

int
rcs_is_addr_any(struct rc_addrlist *al)
{
	return rcs_is_addr_name(al, "IP_ANY");
}

int
rcs_is_addr_wildcard(struct rc_addrlist *al)
{
	/* IP_RW (roaming) and IP_ANY (unspecified peer) are the same
	 * for SA endpoints: use the live IKE address, do not expand
	 * to dual-stack :: + 0.0.0.0 and stuff a mixed-family tmpl.
	 */
	return rcs_is_addr_rw(al) || rcs_is_addr_any(al);
}


int
rcs_getaddrlistbymacro(const rc_vchar_t *m, struct rc_addrlist **al0)
{
	char *buf, *p, *ifname, *mname;
	struct rcs_addrmacro *mx;
	struct rc_addrlist *al;
	int error = -1;
	size_t mname_len = 0;
	int mname_allocated = 0;

	/* AM-03: same grammar as rcs_is_addrmacro(); a NULL from the
	 * expander (no eligible address, or enumeration failure, which the
	 * expander logs) is EAI_FAIL; *al0 is written only on success */
	if (m == NULL || m->v == NULL || memchr(m->v, '\0', m->l) != NULL)
		return EAI_NONAME;
	if ((buf = rc_malloc(m->l + 1)) == NULL)
		return EAI_MEMORY;

	memcpy(buf, m->v, m->l);
	buf[m->l] = '\0';

	if ((p = strrchr(buf, '%')) != NULL && *(p + 1) != '\0') {
		mname_len = p - buf;

		if ((mname = rc_malloc(mname_len + 1)) == NULL) {
			error = EAI_MEMORY;
			goto end;	/* free the already-owned buf (AM-02) */
		}
		mname_allocated = 1;

		memcpy(mname, buf, mname_len);
		mname[mname_len] = '\0';

		*p = '\0';
		ifname = p + 1;
	} else
	{
	    mname = buf;
	    ifname = NULL;
	}
	if ((mx = find_addrmacro(mname)) == NULL) {
		error = EAI_NONAME;
		goto end;
	}
	if ((al = (mx->func)(ifname)) == 0) {
		error = EAI_FAIL;
		goto end;
	}

	*al0 = al;
	error = 0;		/* fall through to free buf/mname */

    end:
	if (mname_allocated)
		rc_free(mname);
	rc_free(buf);
	return error;
}

static struct rcs_addrmacro *
find_addrmacro(const char *buf)
{
	size_t i, len, plen;

	plen = strlen(buf);
	for (i = 0; i < ARRAYLEN(rcs_addrmacro_list); i++) {
		len = strlen(rcs_addrmacro_list[i].macro);
		if (len != plen)
			continue;
		if (memcmp(buf, rcs_addrmacro_list[i].macro, len) == 0)
		    return &rcs_addrmacro_list[i];
	}
	return NULL;
}

void
rcs_free_addrlist(struct rc_addrlist *head)
{
	struct rc_addrlist *n, *next;

	for (n = head; n; n = next) {
		next = n->next;
		free_addrlist(n);
	}
}

static void
free_addrlist(struct rc_addrlist *n)
{
	switch (n->type) {
	case RCT_ADDR_INET:
		rc_free(n->a.ipaddr);
		break;
	case RCT_ADDR_FQDN:
	case RCT_ADDR_MACRO:
	case RCT_ADDR_FILE:
		rc_vfree(n->a.vstr);
		break;
	default:
		/*
		 * HERMES_CONFIG_ADDRLIST_COPY DC-02: an unknown type has no
		 * payload we know how to release, but the node itself must
		 * still be freed (returning here leaked it).
		 */
		break;
	}
	rc_free(n);
}

static struct rc_addrlist *
rcs_exmacro_my_ip(const char *ifname)
{
	return getifaddrlist(AF_UNSPEC, ifname);
}

static struct rc_addrlist *
rcs_exmacro_my_ip_ipv6(const char *ifname)
{
	return getifaddrlist(AF_INET6, ifname);
}

/*
 * HERMES_IPV6_MACRO_FILTERS VF-01/VF-04: keep the nodes of al for which
 * keep() is true, in their original order, freeing every other node once;
 * returns the new head (NULL when nothing is kept).  Kept nodes are not
 * rebuilt, so family, address, port, prefix and IPv6 scope id survive
 * unchanged (VF-03).  All traversal state is automatic (the former static
 * pointers made each filter non-reentrant for no reason).
 */
static struct rc_addrlist *
filter_addrlist(struct rc_addrlist *al,
    int (*keep)(const struct sockaddr *))
{
	struct rc_addrlist *head = NULL, **tailp = &head, *a, *next;

	for (a = al; a; a = next) {
		next = a->next;
		a->next = NULL;
		if (a->type == RCT_ADDR_INET && a->a.ipaddr != NULL &&
		    keep(a->a.ipaddr)) {
			*tailp = a;
			tailp = &a->next;
		} else
			free_addrlist(a);
	}
	return head;
}

/*
 * VF-02: MY_IPV6_GLOBAL is an exclusion policy, not a routability test:
 * it drops link-local, site-local (deprecated), multicast, loopback,
 * IPv4-compatible, IPv4-mapped and unspecified addresses and keeps every
 * other IPv6 unicast address.  Unique-local fc00::/7 is kept: RFC 4193
 * section 3.3 gives it global scope.  Tentative/duplicate addresses are
 * dropped earlier by the interface enumeration (getifaddrlist), not here.
 */
static int
keep_v6_global(const struct sockaddr *sa)
{
	const struct in6_addr *in6;

	if (sa->sa_family != AF_INET6)
		return 0;
	in6 = &((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr;
	return !(IN6_IS_ADDR_LINKLOCAL(in6) ||
	    IN6_IS_ADDR_SITELOCAL(in6) ||
	    IN6_IS_ADDR_MULTICAST(in6) ||
	    IN6_IS_ADDR_LOOPBACK(in6) ||
	    IN6_IS_ADDR_V4COMPAT(in6) ||
	    IN6_IS_ADDR_V4MAPPED(in6) ||
	    IN6_IS_ADDR_UNSPECIFIED(in6));
}

static int
keep_v6_linklocal(const struct sockaddr *sa)
{
	if (sa->sa_family != AF_INET6)
		return 0;
	return IN6_IS_ADDR_LINKLOCAL(
	    &((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr);
}

static struct rc_addrlist *
rcs_exmacro_my_ip_ipv6_global(const char *ifname)
{
	return filter_addrlist(getifaddrlist(AF_INET6, ifname),
	    keep_v6_global);
}

static struct rc_addrlist *
rcs_exmacro_my_ip_ipv6_linklocal(const char *ifname)
{
	return filter_addrlist(getifaddrlist(AF_INET6, ifname),
	    keep_v6_linklocal);
}

static struct rc_addrlist *
rcs_exmacro_my_ip_ipv4(const char *ifname)
{
	return getifaddrlist(AF_INET, ifname);
}

static struct rc_addrlist *
rcs_exmacro_my_ip_hoa(const char *ifname)
{
	return getifaddrlist(AF_UNSPEC, ifname);
}

static struct rc_addrlist *
/*ARGSUSED*/
rcs_exmacro_ip_unspecified(const char *ifname)
{
	struct rc_addrlist *new_head = 0, *new, **lastap;
	struct addrinfo hints, *ai = 0, *ap;
	int error;

	lastap = &new_head;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET6;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_protocol = IPPROTO_UDP;
	if ((error = getaddrinfo("::", NULL, &hints, &ai)) != 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "%s.\n", gai_strerror(error));
		return NULL;
	}

	for (ap = ai; ap; ap = ap->ai_next) {
		in_port_t *prt = rcs_getsaport(ap->ai_addr);
		if (prt == NULL) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "bad address family %d.\n", ap->ai_addr->sa_family);
			goto out;
		}
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			goto nomemory;
		}
		new->type = RCT_ADDR_INET;
		new->port = ntohs(*prt);
		new->prefixlen = 128;
		if ((new->a.ipaddr = rcs_sadup(ap->ai_addr)) == NULL) {
			rc_free(new);	/* not linked yet */
			goto nomemory;
		}
		*lastap = new;
		lastap = &new->next;
	}
	freeaddrinfo(ai);
	ai = NULL;	/* "out" must not free it again */
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_protocol = IPPROTO_UDP;
	if ((error = getaddrinfo("0.0.0.0", NULL, &hints, &ai)) != 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "%s.\n", gai_strerror(error));
		goto out;
	}

	for (ap = ai; ap; ap = ap->ai_next) {
		in_port_t *prt = rcs_getsaport(ap->ai_addr);
		if (prt == NULL) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "bad address family %d.\n", ap->ai_addr->sa_family);
			goto out;
		}
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			goto nomemory;
		}
		new->type = RCT_ADDR_INET;
		new->port = ntohs(*prt);
		new->prefixlen = 32;
		if ((new->a.ipaddr = rcs_sadup(ap->ai_addr)) == NULL) {
			rc_free(new);	/* not linked yet */
			goto nomemory;
		}
		*lastap = new;
		lastap = &new->next;
	}
	freeaddrinfo(ai);

	return new_head;
nomemory:
	plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
out:
	rcs_free_addrlist(new_head);
	if (ai != NULL)
		freeaddrinfo(ai);
	return NULL;
}

static struct rc_addrlist *
getifaddrlist(int family, const char *ifname)
{
	/* IE-05: appends go through a tail pointer (order unchanged).
	 * NULL means "nothing eligible" as well as "enumeration failed";
	 * rcs_getifaddrlist() reports both as -1 and its callers treat them
	 * alike (no usable local address), so the distinction is not kept. */
	struct rc_addrlist *new_head = 0, *new = 0, **tailp = &new_head;
	struct sockaddr_in6 *sin6;
#ifdef HAVE_GETIFADDRS
	struct ifaddrs *ifa0, *ifap;

	if (getifaddrs(&ifa0))
	{
	    plog(PLOG_INTERR, PLOGLOC, NULL,
		    "getifaddrs failed\n");
	    return NULL;
	}

	for (ifap = ifa0; ifap; ifap = ifap->ifa_next) {
		if (!ifap->ifa_addr)
			continue;
		if (ifname && strcmp(ifname, ifap->ifa_name))
			continue;
#ifdef AF_LINK
		if (family == AF_LINK)
			continue;
#endif
		if (family != AF_UNSPEC &&
		    ifap->ifa_addr->sa_family != family)
			continue;
#ifdef __linux__
		/* IE-05: this entry comes from the snapshot being walked, so
		 * suitable_ifaddr6()'s second getifaddrs() (one per IPv6
		 * candidate) only re-proved that it exists; check the DAD
		 * state directly.  Same policy, one enumeration. */
		if (ifap->ifa_addr->sa_family == AF_INET6) {
			if (linux_ifaddr6_tentative(ifap->ifa_name,
			    &((struct sockaddr_in6 *)ifap->ifa_addr)->sin6_addr))
				continue;
		} else
#endif
		if (!suitable_ifaddr(ifap->ifa_name, ifap->ifa_addr))
			continue;
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			rcs_free_addrlist(new_head);	/* IE-03: free partial */
			freeifaddrs(ifa0);
			return NULL;
		}
		new->type = RCT_ADDR_INET;
		new->port = ntohs(*rcs_getsaport(ifap->ifa_addr));
		if ((new->a.ipaddr = rcs_sadup(ifap->ifa_addr)) == NULL) {
			rc_free(new);
			rcs_free_addrlist(new_head);	/* IE-03 + NULL dup */
			freeifaddrs(ifa0);
			return NULL;
		}
		if (ifap->ifa_addr->sa_family == AF_INET6) {
			sin6 = (void *)new->a.ipaddr;
#ifdef __KAME__
			if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr) ||
			    IN6_IS_ADDR_SITELOCAL(&sin6->sin6_addr)) {
				uint16_t scope_id;
				memcpy(&scope_id, &sin6->sin6_addr.s6_addr[2],
				    sizeof(scope_id));
				/*
				 * Restore KAME-mangled scoped address;
				 * KAME after July 2005 doesn't expose this
				 * to the userland.
				 */
				if (scope_id != 0) {
					sin6->sin6_scope_id = ntohs(scope_id);
					sin6->sin6_addr.s6_addr[2] = 0;
					sin6->sin6_addr.s6_addr[3] = 0;
				}
			}
#endif
#ifdef HAVE_GETIFADDRS_LL_SIN6_SCOPE_ID_BUG
			/*
			 * The getifaddrs() function in glibc before 2.3.4
			 * has a bug that wrong sin6_scope_ids are returned
			 * for link local addresses.
			 */
			if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) {
				static int sin6_ll_scope_id_bug = 0;
				switch (sin6_ll_scope_id_bug) {
				case 0:		/* undecided */
					if (sin6->sin6_scope_id ==
					    if_nametoindex(ifap->ifa_name)) {
						sin6_ll_scope_id_bug = 2;
						break;
					}
					sin6_ll_scope_id_bug = 1;
					/* FALLTHROUGH */
				case 1:		/* have the bug */
					sin6->sin6_scope_id =
					    if_nametoindex(ifap->ifa_name);
					break;
				default:	/* not have the bug */
					break;
				}
			}
#endif
		}
		*tailp = new;
		tailp = &new->next;
	}
	freeifaddrs(ifa0);
#else /*!HAVE_GETIFADDRS*/
	int s, maxif, len;
	struct ifreq *iflist;
	struct ifconf ifconf;
	struct ifreq *ifr, *ifr_end;

	maxif = if_maxindex() + 1;
	len = maxif * sizeof(struct sockaddr_storage) * 4; /* guess guess */

	if ((iflist = (struct ifreq *)rc_malloc(len)) == NULL) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "no memory.\n");
		return NULL;
	}

	if ((s = socket(PF_INET, SOCK_DGRAM, 0)) < 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "socket(SOCK_DGRAM) failed: %s\n", strerror(errno));
		rc_free(iflist);
		return NULL;
	}
	memset(&ifconf, 0, sizeof(ifconf));
	ifconf.ifc_req = iflist;
	ifconf.ifc_len = len;
	if (ioctl(s, SIOCGIFCONF, &ifconf) < 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "ioctl(SIOCGIFCONF) failed: %s\n", strerror(errno));
		rc_free(iflist);
		close(s);	/* IE-03: don't leak the socket */
		return NULL;
	}
	close(s);

	/* Look for this interface in the list */
	ifr_end = (struct ifreq *)(ifconf.ifc_buf + ifconf.ifc_len);

#define RCF_IFREQ_LEN(p) \
  (sizeof((p)->ifr_name) + (p)->ifr_addr.sa_len > sizeof(struct ifreq) \
    ? sizeof((p)->ifr_name) + (p)->ifr_addr.sa_len : sizeof(struct ifreq))

	for (ifr = ifconf.ifc_req;
	     ifr < ifr_end;
	     ifr = (struct ifreq *)((caddr_t)ifr + RCF_IFREQ_LEN(ifr))) {
		/* IE-04: the fallback must honor the requested ifname, as the
		 * getifaddrs branch does - otherwise it returns every matching
		 * interface's addresses. */
		if (ifname && !rcs_ifreq_name_eq(ifname, ifr->ifr_name))
			continue;
		if (family != AF_UNSPEC &&
		    ifr->ifr_addr.sa_family != family)
			continue;
		if (!suitable_ifaddr(ifr->ifr_name, &ifr->ifr_addr))
			continue;
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			rcs_free_addrlist(new_head);	/* IE-03: free partial */
			rc_free(iflist);
			return NULL;
		}
		new->type = RCT_ADDR_INET;
		new->port = ntohs(*rcs_getsaport(&ifr->ifr_addr));
		if ((new->a.ipaddr = rcs_sadup(&ifr->ifr_addr)) == NULL) {
			rc_free(new);
			rcs_free_addrlist(new_head);	/* IE-03 + NULL dup */
			rc_free(iflist);
			return NULL;
		}
		if (ifr->ifr_addr.sa_family == AF_INET6) {
			sin6 = (struct sockaddr_in6 *)new->a.ipaddr;
			if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr) ||
			    IN6_IS_ADDR_SITELOCAL(&sin6->sin6_addr)) {
				sin6->sin6_scope_id =
				    ntohs(*(uint16_t *)&sin6->sin6_addr.s6_addr[2]);
				sin6->sin6_addr.s6_addr[2] = 0;
				sin6->sin6_addr.s6_addr[3] = 0;
			}
		}
		*tailp = new;
		tailp = &new->next;
	}
	rc_free(iflist);
#undef RCF_IFREQ_LEN
#endif

	return new_head;
}

#ifndef HAVE_GETIFADDRS
static int
if_maxindex()
{
	struct if_nameindex *p, *p0;
	int max = 0;

	p0 = if_nameindex();
	for (p = p0; p && p->if_index && p->if_name; p++) {
		if (max < p->if_index)
			max = p->if_index;
	}
	if_freenameindex(p0);
	return max;
}
#endif

/*
 * it return all addresses.
 */
/*
 * N1: compare a requested interface name against an ifreq ifr_name,
 * which is IFNAMSIZ bytes and need not be NUL-terminated.  A request
 * that cannot fit in ifr_name never matches (rather than matching a
 * truncated prefix).
 */
int
rcs_ifreq_name_eq(const char *want, const char *ifrname)
{
	if (!want || !ifrname)
		return 0;
	if (strnlen(want, IFNAMSIZ) >= IFNAMSIZ)
		return 0;
	return strncmp(want, ifrname, IFNAMSIZ) == 0;
}

int
rcs_getifaddrlist(struct rc_addrlist **al0)
{
	struct rc_addrlist *al;

	if ((al = getifaddrlist(AF_UNSPEC, NULL)) == NULL)
		return -1;
	*al0 = al;

	return 0;
}

/*
 * check the interface is suitable or not
 */
static int
suitable_ifaddr(const char *ifname, const struct sockaddr *ifaddr)
{
	switch(ifaddr->sa_family) {
	case AF_INET:
		return 1;
	case AF_INET6:
		return suitable_ifaddr6(ifname, ifaddr);
	default:
		return 0;
	}
	/*NOTREACHED*/
}

#ifdef __linux__
#include <linux/if_addr.h>	/* IFA_F_TENTATIVE, IFA_F_DADFAILED */
#endif
/* Linux ABI values of the if_inet6 flags column, for non-Linux builds
 * of the (portable) parser below. */
#ifndef IFA_F_DADFAILED
#define IFA_F_DADFAILED	0x08
#endif
#ifndef IFA_F_TENTATIVE
#define IFA_F_TENTATIVE	0x40
#endif

/*
 * IE-02: glibc's getifaddrs() does not expose per-IPv6-address state in
 * ifa_data (it is NULL for AF_INET6 entries), so the former
 * *(unsigned int*)ifa->ifa_data read never ran and tentative / DAD-failed
 * addresses were silently accepted.  Read the real IFA_F_* flags from
 * /proc/net/if_inet6 (format: addr ifindex prefix scope flags device, all
 * hex but the device) and exclude IFA_F_TENTATIVE / IFA_F_DADFAILED.
 *
 * rcs_if_inet6_tentative() takes the file path so the parser can be pinned
 * against fixtures; it returns 1 if the address is tentative or
 * DAD-failed, 0 if listed and usable or not listed, and -1 if the file
 * cannot be opened.  The caller treats -1 as "usable" on purpose (N7
 * decision): without /proc (chroot, non-Linux emulation) refusing every
 * IPv6 address would be a regression, and the kernel itself refuses to
 * source from a tentative address, so failing open here only loses the
 * early filtering.
 */
int
rcs_if_inet6_tentative(const char *path, const char *ifname,
    const struct in6_addr *addr)
{
	FILE *f;
	char hexi[33];
	char line[256];
	int i, r = 0;

	for (i = 0; i < 16; i++)
		snprintf(&hexi[i * 2], 3, "%02x", addr->s6_addr[i]);
	hexi[32] = '\0';

	if ((f = fopen(path, "r")) == NULL)
		return -1;

	while (fgets(line, sizeof(line), f)) {
		char a[64] = "";
		char dev[64] = "";
		char *p, *end;
		unsigned long flags = 0;

		/* addr ifindex prefix scope flags [device] */
		if ((p = strtok(line, " \t\n")) == NULL)
			continue;
		snprintf(a, sizeof(a), "%s", p);
		if (strtok(NULL, " \t\n") == NULL ||	/* ifindex */
		    strtok(NULL, " \t\n") == NULL ||	/* prefix  */
		    strtok(NULL, " \t\n") == NULL)	/* scope   */
			continue;
		if ((p = strtok(NULL, " \t\n")) == NULL)
			continue;
		flags = strtoul(p, &end, 16);
		if (end == p || *end != '\0')
			continue;	/* malformed flags field */
		if ((p = strtok(NULL, " \t\n")) != NULL)
			snprintf(dev, sizeof(dev), "%s", p);

		if (strcmp(a, hexi) == 0 &&
		    (ifname == NULL || strcmp(dev, ifname) == 0)) {
			r = (flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE)) ?
			    1 : 0;
			break;
		}
	}
	fclose(f);
	return r;
}

#ifdef __linux__
static int
linux_ifaddr6_tentative(const char *ifname, const struct in6_addr *addr)
{
	/* -1 (no /proc) is treated as usable; see rcs_if_inet6_tentative */
	return rcs_if_inet6_tentative("/proc/net/if_inet6", ifname, addr) == 1;
}
#endif

static int
suitable_ifaddr6(const char *ifname, const struct sockaddr *ifaddr)
{
#ifdef __linux__

	struct ifaddrs *ifa = 0, *ifl;
	unsigned int suitable = 0;

	if (ifaddr == NULL || ifaddr->sa_family != AF_INET6)
	    return 0;

	if(getifaddrs(&ifl))
	    return 0;

	for (ifa = ifl; ifa != NULL; ifa = ifa->ifa_next)
	{
	   if (strcmp(ifa->ifa_name, ifname) != 0)
	       continue;

	   /* IE-01: validate the CANDIDATE family before touching
	    * IPv6-specific fields - a same-interface entry may be IPv4 or
	    * link-layer, whose sockaddr is too short to read sin6_addr
	    * from.  Also handle a NULL ifa_addr up front. */
	   if (ifa->ifa_addr == NULL ||
	       ifa->ifa_addr->sa_family != AF_INET6)
	       continue;

	   struct sockaddr_in6 *sin6_list = (struct sockaddr_in6*)ifa->ifa_addr;
	   struct sockaddr_in6 *sin6_target = (struct sockaddr_in6*)ifaddr;

	   if (memcmp(&sin6_list->sin6_addr, &sin6_target->sin6_addr, sizeof(struct in6_addr)) == 0)
	   {
	       /* IE-02: glibc leaves ifa_data NULL for AF_INET6, so the old
	        * IFA_F_* cast never ran; read the real flags from
	        * /proc/net/if_inet6 and exclude tentative / DAD-failed. */
	       suitable = linux_ifaddr6_tentative(ifname,
		   &sin6_target->sin6_addr) ? 0 : 1;
	       break;
	   }
	}

	freeifaddrs(ifl);

	/* suitable is 0 (not suitable) when no candidate matched (IE-01):
	 * it is no longer left undefined on the no-match path. */
	return suitable;
#else
	struct in6_ifreq ifr6;
	int s;

	if (ifaddr->sa_family != AF_INET6)
		return 0;

	s = socket(PF_INET6, SOCK_DGRAM, 0);
	if (s == -1)
		return 0;	/* XXX fatal */

	memset(&ifr6, 0, sizeof(ifr6));
	strlcpy(ifr6.ifr_name, ifname, sizeof(ifr6.ifr_name));

	memcpy(&ifr6.ifr_addr, ifaddr, sizeof(struct sockaddr_in6));

	if (ioctl(s, SIOCGIFAFLAG_IN6, &ifr6) < 0) {
		close(s);
		return 0;	/* XXX fatal */
	}

	close(s);

	if (ifr6.ifr_ifru.ifru_flags6 & IN6_IFF_DUPLICATED ||
	    ifr6.ifr_ifru.ifru_flags6 & IN6_IFF_DETACHED ||
	    ifr6.ifr_ifru.ifru_flags6 & IN6_IFF_ANYCAST)
		return 0;

	/* suitable */
	return 1;
#endif
}

/*
 * like getaddrinfo(), it return a addrlist structure.
 *
 * HERMES_ADDRESS_PARSING_SOURCE_NOTES AS-03/AS-05 contract, by flag:
 *   numeric IPv4/IPv6 text -> RCT_ADDR_INET node(s) for every flag;
 *   a macro name (rcs_is_addrmacro grammar):
 *     RCT_ADDR_INET (or 0)   -> expanded to RCT_ADDR_INET nodes;
 *     RCT_ADDR_FQDN/MACRO    -> one RCT_ADDR_MACRO node, not expanded;
 *   any other text:
 *     RCT_ADDR_FQDN          -> one RCT_ADDR_FQDN string node (no lookup);
 *     RCT_ADDR_INET/MACRO    -> EAI_NONAME (no DNS lookup is made).
 * "/N" sets the prefix (bounded per family) and portstr the port of every
 * node.  Any other flag value is EAI_BADFLAGS.  *al0 is written only on
 * success; on any failure it is left as the caller had it.
 */
int
rcs_getaddrlist(const char *addrstr0, const char *portstr0, rc_type flag,
    struct rc_addrlist **al0)
{
	struct rc_addrlist *new_head = 0, *new = 0, **lastap, *p;
	struct addrinfo hints, *ai = 0, *ap;
	char *addrstr = 0, *mp, *prefstr = 0;
	int prefixlen = 0, have_prefix = 0;
	rc_vchar_t *vaddr = 0;
	int nport;
	char portstr[15];
	int error = -1;

	if (flag == 0)
		flag = RCT_ADDR_INET;
	if (flag != RCT_ADDR_INET && flag != RCT_ADDR_FQDN &&
	    flag != RCT_ADDR_MACRO)
		return EAI_BADFLAGS;

	/*
	 * copy addrstr0 to new buffer for future modification,
	 * and get the prefix length if needed.
	 */
	switch (rc_strex((char *)(intptr_t)addrstr0, &addrstr)) {
	case 0: break;
	case -1: return EAI_MEMORY;
	default: return EAI_FAIL;
	}
	if ((mp = strchr(addrstr, '/')) != NULL) {
		*mp = '\0';
		prefstr = mp + 1;
	}
	if (prefstr) {
		long pl;
		char *pend;

		/* AS-01: the prefix must be a fully-consumed decimal non-
		 * negative number within the widest family bound (IPv6 /128).
		 * A negative, empty, overflowing, or >128 prefix is rejected
		 * (do not let a wrapped/narrowed strtol produce garbage). */
		pl = strtol(prefstr, &pend, 10);
		if (pend == prefstr || *pend != '\0' ||
		    pl < 0 || pl > 128) {
			rc_free(addrstr);
			return EAI_FAIL;
		}
		prefixlen = (int)pl;
		have_prefix = 1;	/* prefstr points into addrstr */
	}

	/* extend the port string */
	if ((nport = rcs_getport(portstr0)) == -1) {
		rc_free(addrstr);
		return EAI_SERVICE;
	}
	snprintf(portstr, sizeof(portstr), "%d", nport);

	/* addrstr seems a macro string */
	if ((vaddr = rc_vnew(addrstr, strlen(addrstr))) == 0) {
		rc_free(addrstr);
		return EAI_MEMORY;
	}
	switch (rcs_is_addrmacro(vaddr)) {
	case -1:
		rc_vfree(vaddr);
		rc_free(addrstr);
		return EAI_MEMORY;
	case 0:
		break;
	default:
		rc_free(addrstr);
		switch (flag) {
		case RCT_ADDR_INET:
			/* extend the macro into a local list; publish on
			 * success only (AS-05) */
			error = rcs_getaddrlistbymacro(vaddr, &new_head);
			rc_vfree(vaddr);
			if (error != 0)
				return error;
			for (p = new_head; p; p = p->next) {
				in_port_t *prt;
				int pfam = p->a.ipaddr ? p->a.ipaddr->sa_family : AF_UNSPEC;
				p->port = nport;
				/* AS-01: family-specific prefix bound on each expanded
				 * macro result, mirroring the numeric path */
				if (have_prefix &&
				    prefixlen > (pfam == AF_INET6 ? 128 : 32)) {
					rcs_free_addrlist(new_head);
					return EAI_FAIL;
				}
				p->prefixlen = prefixlen;

				prt = rcs_getsaport(p->a.ipaddr);
				if (prt == NULL) {
					rcs_free_addrlist(new_head);
					return EAI_FAMILY;
				}
				*prt = htons(nport);
			}
			*al0 = new_head;
			return 0;
		default:	/* flag validated above */
		case RCT_ADDR_FQDN:
		case RCT_ADDR_MACRO:
			/* just set the macro as is */
			if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
				rc_vfree(vaddr);	/* AS-04 */
				return EAI_MEMORY;
			}
			new->type = RCT_ADDR_MACRO;
			new->port = nport;
			new->prefixlen = prefixlen;
			new->a.vstr = vaddr;
			*al0 = new;
			return 0;
		}
		/*NOTREACHED*/
	}
	rc_vfree(vaddr);

	/* the caller expected the string is a macro */
	if (flag == RCT_ADDR_MACRO) {
		rc_free(addrstr);	/* AS-04: addrstr is still owned here */
		return EAI_NONAME;
	}

	/* skip it if the string is likely to the numeric ip address */
	memset(&hints, 0, sizeof(hints));
	hints.ai_flags = AI_NUMERICHOST;
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_protocol = IPPROTO_UDP;
	error = getaddrinfo(addrstr, portstr, &hints, &ai);
	if (error == EAI_NONAME
#if defined(EAI_NODATA) && EAI_NODATA != EAI_NONAME
	    || error == EAI_NODATA
#endif
	) {
		/* the caller wants it to set the string as is */
		if (flag != RCT_ADDR_FQDN) {
			rc_free(addrstr);
			return EAI_NONAME;
		}
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			rc_free(addrstr);
			return EAI_MEMORY;
		}
		new->type = RCT_ADDR_FQDN;
		new->port = nport;
		new->prefixlen = prefixlen;
		if ((new->a.vstr = rc_vnew(addrstr, strlen(addrstr))) == 0) {
			rc_free(addrstr);
			rc_free(new);
			return EAI_MEMORY;
		}
		rc_free(addrstr);
		*al0 = new;
		return 0;
	}
	rc_free(addrstr);
	if (error != 0)
		return error;

	lastap = &new_head;
	for (ap = ai; ap; ap = ap->ai_next) {
		int fam = ap->ai_family;
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			rcs_free_addrlist(new_head);
			freeaddrinfo(ai);
			return EAI_MEMORY;
		}
		new->type = RCT_ADDR_INET;
		new->prefixlen = rcs_getsaaddrlen(ap->ai_addr) << 3;
		if (new->prefixlen == 0) {
			rc_free(new);	/* AS-04: free the unlinked node */
			rcs_free_addrlist(new_head);
			freeaddrinfo(ai);
			return EAI_FAMILY;
		}
		new->port = ntohs(*rcs_getsaport(ap->ai_addr));
		if (have_prefix) {
			/* AS-01: enforce the family-specific prefix bound */
			if (prefixlen > (fam == AF_INET6 ? 128 : 32)) {
				rc_free(new);	/* AS-04 */
				rcs_free_addrlist(new_head);
				freeaddrinfo(ai);
				return EAI_FAIL;
			}
			new->prefixlen = prefixlen;
		}
		if ((new->a.ipaddr = rcs_sadup(ap->ai_addr)) == NULL) {
			rc_free(new);	/* AS-04 */
			rcs_free_addrlist(new_head);
			freeaddrinfo(ai);
			return EAI_MEMORY;
		}
		*lastap = new;
		lastap = &new->next;
	}
	freeaddrinfo(ai);
	*al0 = new_head;

	return 0;
}

int
rcs_getport(const char *str)
{
	int nport = 0;
	long lport;
	struct servent *ent;
	char *bp;

	if (str == 0)
		return RC_PORT_ANY;	/* any port (wildcard sentinel 0) */
	if (strcmp(str, "any") == 0) {
		return RC_PORT_ANY;
	} else if ((ent = getservbyname(str, NULL)) != NULL) {
		return ntohs(ent->s_port);
	}
	/* AS-02: require a consumed digit, no trailing text, and a valid
	 * 16-bit port (0..65535; 0 is the RC_PORT_ANY wildcard).  Negative
	 * or overflow values and an empty/underspecified string are invalid
	 * (return -1, which the caller maps to EAI_SERVICE), so a macro path
	 * cannot htons() a wrapped or out-of-range port. */
	/* Range-check the long BEFORE narrowing: on LP64 a value such as
	 * "4294967297" fits a long (no ERANGE) but (int) truncates it to 1,
	 * which used to pass the 0..65535 check.  Plain decimal digits only
	 * (strtol would also take leading blanks and a sign). */
	if (!isdigit((unsigned char)str[0]))
		return -1;
	errno = 0;
	lport = strtol(str, &bp, 10);
	if (errno == ERANGE || bp == str || *bp != '\0' ||
	    lport < 0 || lport > 65535)
		return -1;
	nport = (int)lport;

	return nport;
}

/*
 * Expand an address list into numeric RCT_ADDR_INET nodes.
 *
 * HERMES_ADDRESS_LIST_EXPANSION contract:
 *  AX-03 *dst is written only on success (NULL for an empty source); on
 *        failure it keeps whatever the caller had and every node built so
 *        far is freed.  On success the caller takes ownership of *dst; a
 *        list previously held there is not freed here.  src is not changed.
 *  AX-04 INET nodes are copied (sockaddr, port, prefix).  FQDN and MACRO
 *        nodes are resolved with the node's port; a node prefix (a macro
 *        such as "MY_IP/64" keeps it in ->prefixlen, not in the string) is
 *        applied to each result within that result's family bound.  FILE
 *        and unknown node types are refused (EAI_FAMILY), never resolved as
 *        a hostname.
 *  AX-01 the output is assembled in one pass through a tail pointer, so
 *        the work is linear in the size of the result.
 * Returns 0 or an EAI_* code.
 */
int
rcs_extend_addrlist(struct rc_addrlist *src, struct rc_addrlist **dst)
{
	struct rc_addrlist *new_head = 0, *new, **tailp = &new_head;
	char strport[15];
	int error;

	while (src) {
		snprintf(strport, sizeof(strport), "%d", src->port);
		switch (src->type) {
		case RCT_ADDR_FQDN:
		case RCT_ADDR_MACRO:
		{
			const char *name;
			struct rc_addrlist *p;

			/*
			 * This function never called recursively, so
			 * rc_vmem2str() may be ok.
			 */
			if ((name = rc_vmem2str(src->a.vstr)) == NULL) {
				error = EAI_MEMORY;
				goto err;
			}
			new = NULL;
			error = rcs_getaddrlist(name, strport, RCT_ADDR_INET,
			    &new);
			if (error)
				goto err;
			*tailp = new;
			for (p = new; p != NULL; p = p->next) {
				if (src->prefixlen != 0) {
					if (!rcs_prefixlen_ok(p->a.ipaddr,
					    src->prefixlen)) {
						error = EAI_FAIL;
						goto err;
					}
					p->prefixlen = src->prefixlen;
				}
				tailp = &p->next;
			}
			break;
		}
		case RCT_ADDR_INET:
			if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
				error = EAI_MEMORY;
				goto err;
			}
			new->type = src->type;
			new->port = src->port;
			new->prefixlen = src->prefixlen;
			if (!(new->a.ipaddr = rcs_sadup(src->a.ipaddr))) {
				rc_free(new);
				error = EAI_MEMORY;
				goto err;
			}
			*tailp = new;
			tailp = &new->next;
			break;
		default:
			error = EAI_FAMILY;
			goto err;
		}
		src = src->next;
	}

	*dst = new_head;

	return 0;

    err:
	rcs_free_addrlist(new_head);

	return error;
}

/*
 * HERMES_ADDRESS_LIST_EXPANSION AX-02: an IPv4/IPv6-only helper.  The copy
 * length comes from the family (all fields, incl. IPv6 port, flowinfo and
 * scope id, are kept); an unsupported family, or on sa_len platforms a
 * length shorter than the family's structure, returns NULL.
 */
struct sockaddr *
rcs_sadup(const struct sockaddr *src)
{
	struct sockaddr *dst;
	int len;

	if (src == NULL || (len = rcs_getsalen(src)) == 0)
		return 0;
#ifdef HAVE_SA_LEN
	/* sa_len 0 is "not filled in" (many callers build a sockaddr_in
	 * without sin_len, as on Linux): use the family size.  Only a set
	 * but short length is refused. */
	if (src->sa_len != 0 && src->sa_len < len)
		return 0;
#endif
	if ((dst = rc_malloc(len)) == NULL)
		return 0;

	memcpy(dst, src, len);
#ifdef HAVE_SA_LEN
	dst->sa_len = len;
#endif

	return dst;
}

int
rcs_getsalen(const struct sockaddr *s)
{
	switch (s->sa_family) {
	case AF_INET:
		return sizeof(struct sockaddr_in);
	case AF_INET6:
		return sizeof(struct sockaddr_in6);
	default:
		return 0;	/* XXX fatal error */
	}
}

int
rcs_getsaaddrlen(const struct sockaddr *s)
{
	switch (s->sa_family) {
	case AF_INET:
		return sizeof(struct in_addr);
	case AF_INET6:
		return sizeof(struct in6_addr);
	default:
		return 0;	/* XXX fatal error */
	}
}
const char *
rcs_sa2str_wop(const struct sockaddr *sa)
{
	rc_vchar_t *addr;
	int niflags = NI_NUMERICHOST | NI_NUMERICSERV;

	if (sa == NULL)
		return NULL;
	addr = rbuf_getlb();
	if (addr == NULL)
		return "error";	/* HERMES_ADDRESS_FORMATTING AF-03 */
	if (getnameinfo(sa, (socklen_t)SA_LEN(sa), addr->v, (socklen_t)addr->l,
	    NULL, 0, niflags))
		return "error";

	return addr->v;
}

const char *
rcs_sa2str(const struct sockaddr *sa)
{
	rc_vchar_t *port, *addr, *vbuf;
	int niflags = NI_NUMERICHOST | NI_NUMERICSERV;

	if (sa == NULL)
		return NULL;
	addr = rbuf_getlb();
	port = rbuf_getsb();
	/*
	 * HERMES_ADDRESS_FORMATTING AF-03: every one of the ~160 callers
	 * passes the result straight to a "%s" conversion and none checks
	 * for NULL, so a non-NULL input always yields a printable string
	 * (NULL is reserved for a NULL input).  Scratch-ring OOM (RB-03)
	 * reports itself instead of handing printf a NULL.
	 */
	if (addr == NULL || port == NULL)
		return "error[nomem]";
	if (getnameinfo(sa, (socklen_t)SA_LEN(sa), addr->v, (socklen_t)addr->l,
	    port->v, (socklen_t)port->l, niflags))
		return "error[error]";
	vbuf = rbuf_getvb(strlen(addr->v) + strlen(port->v) + 4);
	if (vbuf == NULL)
		return "error[nomem]";	/* RB-03 / AF-03 */
	snprintf(vbuf->s, vbuf->l, "%s[%s]", addr->s, port->s);

	return vbuf->v;
}

const char *
rcs_addrlist2str(const struct rc_addrlist *al)
{
	switch (al->type) {
	case RCT_ADDR_INET:
		return rcs_sa2str(al->a.ipaddr);
	case RCT_ADDR_FQDN:
	case RCT_ADDR_MACRO:
	case RCT_ADDR_FILE:
		return rc_vmem2str(al->a.vstr);
	default:
		return "*bad addresslist type*";
	}
}

/*
 * compare two sockaddr without the port number.
 * OUT:	0: equal.
 *	1: not equal.
 */
int
rcs_cmpsa_wop(const struct sockaddr *addr1, const struct sockaddr *addr2)
{
	void *sa1, *sa2;

	if (addr1 == 0 && addr2 == 0)
		return 0;
	if (addr1 == 0 || addr2 == 0)
		return 1;

	if (SA_LEN(addr1) != SA_LEN(addr2)
	 || addr1->sa_family != addr2->sa_family)
		return 1;

	sa1 = rcs_getsaaddr(addr1);
	if (sa1 == NULL)
		return 1;

	sa2 = rcs_getsaaddr(addr2);
	if (memcmp(sa1, sa2, rcs_getsaaddrlen(addr1)) != 0)
		return 1;
	if (addr1->sa_family == AF_INET6) {
		if (*rcs_getsascopeid(addr1) != *rcs_getsascopeid(addr2))
			return 1;
	}

	return 0;
}

/*
 * compare two sockaddr strictly.
 * OUT:	0: equal.
 *	1: not equal.
 */
int
rcs_cmpsa(const struct sockaddr *addr1, const struct sockaddr *addr2)
{
	in_port_t *port1, *port2;

	if (addr1 == 0 && addr2 == 0)
		return 0;

	if (rcs_cmpsa_wop(addr1, addr2))
		return 1;

	port1 = rcs_getsaport(addr1);
	port2 = rcs_getsaport(addr2);
	if (*port1 != *port2)
		return 1;

	return 0;
}

/*
 * Compare the CONTENTS of two address lists as unordered multisets: every
 * entry of one side must be matched by a DISTINCT entry of the other (order
 * is not significant).  Returns 0 if the multisets are equal, nonzero
 * otherwise.  The former per-entry "first match" scan reused a matched a2
 * entry, so e.g. [A,A] vs [A,B] compared equal in one direction but unequal
 * in the other.  This implementation claims each matched right-hand index at
 * most once.  RCT_ADDR_MACRO entries are not matched here (they fall to the
 * default case), so two lists of identical macros compare unequal.
 */
int
rcs_addrlist_cmp(struct rc_addrlist *a1, struct rc_addrlist *a2)
{
	struct rc_addrlist *s, *d;
	int n1 = 0, n2 = 0, matched = 0;
	int *used = NULL;
	int i, found;

	for (d = a2; d; d = d->next)
		n2++;
	for (s = a1; s; s = s->next)
		n1++;
	if (n1 != n2) {
		return 1;		/* unequal length */
	}
	if (n2 != 0 && (used = rc_calloc(n2, sizeof(*used))) == NULL)
		return 1;		/* OOM: treat as not-equal */

	for (s = a1; s; s = s->next) {
		found = 0;
		for (d = a2, i = 0; d; d = d->next, i++) {
			if (used[i])
				continue;	/* already claimed (CM-01) */
			if (s->type != d->type || s->port != d->port ||
			    s->prefixlen != d->prefixlen)
				continue;
			switch (s->type) {
			case RCT_ADDR_FQDN:
			case RCT_ADDR_FILE:
				if (rc_vmemcmp(s->a.vstr, d->a.vstr) == 0)
					found = 1;
				break;
			case RCT_ADDR_INET:
				if (rcs_cmpsa(s->a.ipaddr, d->a.ipaddr) == 0)
					found = 1;
				break;
			default:
				break;
			}
			if (found) {
				used[i] = 1;
				matched++;
				break;
			}
		}
		if (!found) {
			rc_free(used);
			return 1;	/* unmatched entry in a1 (CM-01) */
		}
	}
	rc_free(used);

	/* equal counts + each a1 entry consuming a distinct a2 entry implies
	 * every a2 entry matched (CM-01); matched == n2 then holds */
	return (matched == n2) ? 0 : 1;
}

/*
 * Is prefixlen a valid prefix for the family of sa?  0..32 for AF_INET,
 * 0..128 for AF_INET6 (0 is "the family maximum" or IP_ANY in selector
 * terms); anything else, a negative value or an unknown/NULL address is
 * rejected.  Callers must check BEFORE narrowing to a uint8_t field.
 * Returns 1 if valid, 0 if not.
 */
int
rcs_prefixlen_ok(const struct sockaddr *sa, int prefixlen)
{
	if (sa == NULL || prefixlen < 0)
		return 0;
	switch (sa->sa_family) {
	case AF_INET:
		return prefixlen <= 32;
	case AF_INET6:
		return prefixlen <= 128;
	default:
		return 0;
	}
}

/*
 * convert a prefix length to a netmask for IPv4
 */
int
rcs_in_prefixlen2mask(uint32_t *maskp, int len)
{
	static const u_char maskarray[8] = {0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff};
	int bytelen, bitlen, i;

	/* sanity check */
	if (len < 0 || len > 32) {
		plog(PLOG_PROTOERR, PLOGLOC, NULL,
		   "rcs_in_prefixlen2mask: invalid prefix length(%d)\n",
		    len);
		memset(maskp, 0, sizeof(*maskp));	/* CM-04: no stale */
		return -1;	/* N9: a zero mask means "match all"; tell the caller */
	}

	memset(maskp, 0, sizeof(*maskp));
	bytelen = len / 8;
	bitlen = len % 8;
	for (i = 0; i < bytelen; i++)
		*maskp |= ((uint32_t)0xff) << (8 * (3 - i));
	if (bitlen)
		*maskp |= ((uint32_t)maskarray[bitlen - 1]) << (8 * (3 - bytelen));
	return 0;
}

/*
 * convert a prefix length to a netmask for IPv6
 */
int
rcs_in6_prefixlen2mask(struct in6_addr *maskp, int len)
{
	static const u_char maskarray[8] = {0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff};
	int bytelen, bitlen, i;

	/* sanity check */
	if (len < 0 || len > 128) {
		plog(PLOG_PROTOERR, PLOGLOC, NULL,
		   "rcs_in6_prefixlen2mask: invalid prefix length(%d)\n",
		    len);
		memset(maskp, 0, sizeof(*maskp));	/* CM-04: no stale */
		return -1;	/* N9: a zero mask means "match all"; tell the caller */
	}

	memset(maskp, 0, sizeof(*maskp));
	bytelen = len / 8;
	bitlen = len % 8;
	for (i = 0; i < bytelen; i++)
		maskp->s6_addr[i] = 0xff;
	if (bitlen)
		maskp->s6_addr[bytelen] = maskarray[bitlen - 1];
	return 0;
}

uint32_t *
rcs_getsascopeid(const struct sockaddr *sa)
{
	struct sockaddr_in6 *sin6;
	switch (sa->sa_family) {
	case AF_INET6:
		sin6 = (void *)(intptr_t)sa;
		return &sin6->sin6_scope_id;
	default:
		return NULL;
	}
}

in_port_t *
rcs_getsaport(const struct sockaddr *sa)
{
	struct sockaddr_in *sin;
	struct sockaddr_in6 *sin6;
	switch (sa->sa_family) {
	case AF_INET:
		sin = (void *)(intptr_t)sa;
		return &sin->sin_port;
	case AF_INET6:
		sin6 = (void *)(intptr_t)sa;
		return &sin6->sin6_port;
	default:
		return NULL;
	}
}

void *
rcs_getsaaddr(const struct sockaddr *sa)
{
	struct sockaddr_in *sin;
	struct sockaddr_in6 *sin6;
	switch (sa->sa_family) {
	case AF_INET:
		sin = (void *)(intptr_t)sa;
		return &sin->sin_addr;
	case AF_INET6:
		sin6 = (void *)(intptr_t)sa;
		return &sin6->sin6_addr;
	default:
		return NULL;
	}
}

/* Useful IPv6 macros and definitions (derived from NetBSD kernel) */
#define _IN6MASK0        {{{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }}}
#ifndef s6_addr32
#define s6_addr32 __u6_addr.__u6_addr32
#endif
#define _IN6_ARE_MASKED_ADDR_EQUAL(d, a, m)	(	\
	(((d)->s6_addr32[0] ^ (a)->s6_addr32[0]) & (m)->s6_addr32[0]) == 0 && \
	(((d)->s6_addr32[1] ^ (a)->s6_addr32[1]) & (m)->s6_addr32[1]) == 0 && \
	(((d)->s6_addr32[2] ^ (a)->s6_addr32[2]) & (m)->s6_addr32[2]) == 0 && \
	(((d)->s6_addr32[3] ^ (a)->s6_addr32[3]) & (m)->s6_addr32[3]) == 0 )
int
rcs_matchaddr(const struct rc_addrlist *addr, const struct sockaddr *si)
{
	const struct sockaddr_in *sin = (const void *)si;
	const struct sockaddr_in6 *sin6 = (const void *)si;
	const struct rc_addrlist *address;

	for (address = addr; address; address = address->next) {
		const struct sockaddr *sa = (const void *)address->a.ipaddr;
		const struct sockaddr_in *san = (const void *)address->a.ipaddr;
		const struct sockaddr_in6 *san6 = (const void *)address->a.ipaddr;
		switch (sa->sa_family) {
		case AF_INET:
			if (si->sa_family != AF_INET)
				break;

			/* If selector's address is any
			 * address, match the peer's address */
			if (san->sin_addr.s_addr == 0)
				return 1;

			if (address->prefixlen == 0)
			{
			    plog(PLOG_INFO, PLOGLOC, NULL,
				    "IPv4 prefixlen=0, match ANY\n");
			    return 1;
			}

			/* If selector's masked address matches the
		 	 * peer's masked address, match the peer's address */
			/* AM-01: 1..32 inclusive; /32 is an exact host */
			if (address->prefixlen > 0 && address->prefixlen <= 32) {
				uint32_t mask = 0;
				if (rcs_in_prefixlen2mask(&mask,
				    address->prefixlen) != 0)
					break;	/* never match on a bad mask */
				if(((sin->sin_addr.s_addr ^
				    san->sin_addr.s_addr) & ntohl(mask)) == 0) {
					return 1;
				}
			}
			break;
		case AF_INET6:
			if (si->sa_family != AF_INET6)
				break;

			/* If selector's address is any
			 * address, match the peer's address */
			if (san6->sin6_addr.s6_addr32[0] == 0 &&
			    san6->sin6_addr.s6_addr32[1] == 0 &&
			    san6->sin6_addr.s6_addr32[2] == 0 &&
			    san6->sin6_addr.s6_addr32[3] == 0) {
				return 1;
			}

			/* If selector's masked address matches the peer's
		 	 * masked address, match the address of the peer */

			if (address->prefixlen == 0)
			{
			    plog(PLOG_INFO, PLOGLOC, NULL,
				    "IPv6 prefixlen=0, match ANY\n");
			    return 1;
			}

			/* AM-01: 1..128 inclusive; /128 is an exact host */
			if (address->prefixlen > 0 && address->prefixlen <= 128) {
				struct in6_addr mask6 = _IN6MASK0;
				if (rcs_in6_prefixlen2mask(&mask6,
				    address->prefixlen) != 0)
					break;	/* never match on a bad mask */
				if(_IN6_ARE_MASKED_ADDR_EQUAL(&san6->sin6_addr,
					&sin6->sin6_addr, &mask6)) {
					return 1;
				}
			}
			break;
		default:
			plog(PLOG_PROTOERR, PLOGLOC, NULL,
			   "unsupported address family (%d) for selector address\n",
			   sa->sa_family);
			return 0;
		}
	}
	return 0;
};
