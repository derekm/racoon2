/* $Id: spmd_pfkey.c,v 1.86 2008/07/11 22:35:46 mk Exp $ */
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

/*
 * Naming note: despite the file name and the pfkey_* identifiers
 * (pfkey_sock, pfkey_container, pfkey_callback, pfkey_seq_next), this file
 * no longer speaks PF_KEYv2.  It drives the portable rcpfk_* SAD/SPD ABI
 * (lib/if_pfkeyv2.h), which is backed by NETLINK_XFRM on Linux, PF_KEYv2
 * on the BSDs, or the userspace loopback backend.  pfkey_seq_next() hands
 * out the request seq for whichever backend is built (never 0: netlink
 * treats seq 0 as unsolicited).  The names are kept to limit churn.
 */
#include "spmd_includes.h"

#ifdef SPMD_DEBUG
# define DPRINTF(...) SPMD_PLOG(SPMD_L_DEBUG2, __VA_ARGS__)
#else
# define DPRINTF(format, args...)
#endif

#define SAT_AH		1
#define SAT_ESP		2
#define SAT_IPCOMP	4

/**********
           DECLARATIONS
                       **********/

/************************************************************************
 * Initilization at boot time
 ************************************************************************/
/*int spmd_pfkey_init(void);*/
static int spmd_pfkey_receiver(struct task *t);
static int spmd_nonfqdn_sp_add(struct rcf_selector *sl);

/************************************************************************
 * PF_KEY operations
 ************************************************************************/
static int pfkey_sock;
static uint32_t pfkey_seq = 0;

/* netlink seq must never be 0 (kernel treats 0 as the broadcast
 * / report-all marker); skip it on wrap (m5) */
static uint32_t
pfkey_seq_next(void)
{
	uint32_t s = ++pfkey_seq;
	if (s == 0)
		s = ++pfkey_seq;
	return s;
}
/*int spmd_spd_update(struct rcf_selector *sl, struct rcpfk_msg *rc, int urgent);*/
static int spmd_pfkey_send_spdupdate(struct task *t);
static int spmd_spd_delete(uint32_t spid, int urgent);
static int spmd_spd_match_delete(uint32_t spid, rc_type samode,
			struct addrinfo *sres, struct addrinfo *dres,
			int src_plen, int dst_plen, struct addrinfo *sa_sres,
			struct addrinfo *sa_dres, int urgent);
static int spmd_pfkey_send_spddelete(struct task *t);
/*int spmd_migrate(struct rcf_selector *sl, struct rcpfk_msg *rc, int urgent);*/
static int spmd_pfkey_send_migrate(struct task *t);
/*int spmd_spd_flush(int urgent);*/

/************************************************************************
 * PF_KEY Callback functions
 ************************************************************************/
static struct rcpfk_cb pfkey_callback;
static int spmd_pfkey_spdadd_cb(struct rcpfk_msg *rc);
static int spmd_pfkey_spdupdate_cb(struct rcpfk_msg *rc);
static int spmd_pfkey_spddelete_cb(struct rcpfk_msg *rc);
static int spmd_pfkey_spddelete2_cb(struct rcpfk_msg *rc);
static int spmd_pfkey_spdexpire_cb(struct rcpfk_msg *rc);

/************************************************************************
 * rcpfk_msg{} packing functions
 ************************************************************************/
static struct rcpfk_msg pfkey_container; /* used only receive */
/*struct rcpfk_msg *spmd_alloc_rcpfk_msg(void);*/
static void spmd_rcpfk_cont_sock_free(struct rcpfk_msg *rc);
void spmd_free_rcpfk_msg(struct rcpfk_msg *rc);
static int set_satype(struct rcf_selector *sl, struct rcpfk_msg *rc);
static int set_samode(struct rcf_selector *sl, struct rcpfk_msg *rc);
static int set_dir(struct rcf_selector *sl, struct rcpfk_msg *rc);
static int set_ul_proto(struct rcf_selector *sl, struct rcpfk_msg *rc);
static int set_tagname(struct rcf_selector *sl, struct rcpfk_msg *rc);
static int set_reqid(struct rcf_selector *sl, struct rcpfk_msg *rc);
static int set_mark_ifid(struct rcf_selector *sl, struct rcpfk_msg *rc);
static int set_ipsec_level(struct rcf_selector *sl, struct rcpfk_msg *rc);
static int set_pltype(struct rcf_selector *sl, struct rcpfk_msg *rc);
/*int sl_to_rc_wo_addr(struct rcf_selector *sl, struct rcpfk_msg *rc);*/

/************************************************************************
 * FQDN <-> SP inet address resolution
 ************************************************************************/
/*
 * sp_queue_top-->spq-->spq-->NULL
 *                 |
 *                 +-->fl
 *                 |
 *                 +-->fl
 */
struct sp_queue {
	struct sp_queue *next;
	char *sl_index;

	rc_type src_type;
	union {
		struct fqdn_list *src_fl;
		struct sockaddr *src_sa;
	} src;

	rc_type dst_type;
	union {
		struct fqdn_list *dst_fl;
		struct sockaddr *dst_sa;
	} dst;
};

static struct sp_queue *sp_queue_top = NULL;
static int sp_queue_add(const char *sl_index, const struct rc_addrlist *src, const struct rc_addrlist *dst);
static struct sp_queue *sp_queue_search(const char *sl_index);
/*int fqdn_sp_update(void);*/

/************************************************************************
 *  SPID<->SLID list operations
 ************************************************************************/
static struct spid_data *sd_top = NULL;
static int spid_data_srch_by_seq(uint32_t seq, struct spid_data **sdp);
static int spid_data_srch_by_spid(uint32_t spid, struct spid_data **sdp);
#ifdef HAVE_SPDUPDATE_BUG
static int spid_data_srch_by_triplet(const char *slid,
		const struct sockaddr *sl_src,
		const struct sockaddr *sl_dst,
		struct spid_data **sdp);
#endif
int get_slid_by_spid(uint32_t spid, char **slidp);
static int spid_data_update(uint32_t seq, uint32_t spid);
#ifdef HAVE_SPDUPDATE_BUG
static int spid_data_add(uint32_t seq, const char *slid, struct sockaddr *sl_src, struct sockaddr *sl_dst);
#else
static int spid_data_add(uint32_t seq, const char *slid);
#endif
static int spid_data_add_complete(uint32_t spid, const char *slid);
static int spid_data_del(struct spid_data *sd);
static void spid_data_del_by_seq(uint32_t seq);
static void spid_data_restore_triplet(uint32_t seq);
static void spid_undo_queued(uint32_t seq);
static int spid_data_del_by_spid(int32_t spid);
#ifdef SPMD_DEBUG
static int spid_data_dump(void);
#endif
/*const struct spid_data *spid_data_top(void);*/


/************************************************************************
 * Handle SPD entries from other apps (e.g. mobile ipv6)
 ************************************************************************/
static int spmd_handle_external(struct rcpfk_msg *rc);

#ifdef __linux__
static int spmd_pfkey_spddump_cb(struct rcpfk_msg *);
#endif


/**********
           SUBSTANCE
	            **********/

/************************************************************************
 * Initilization at boot time
 ************************************************************************/
/*
 * RB-03 / S6: queue one FQDN selector at startup (add its FQDN end(s) to
 * fqdn_db, then sp_queue_add it for resolution).  The rc_vmem2str scratch
 * can fail (OOM, VB-05); skipping the selector would start spmd with a
 * policy silently missing from the SPD, so the caller fails closed.
 */
static int
spmd_pfkey_init_fqdn_sp(struct rcf_selector *sl, int add_src, int add_dst)
{
	const char *str;

	if (add_src) {
		str = rc_vmem2str(sl->src->a.vstr);
		if (str == NULL)
			goto oom;
		add_fqdn_db(str, strlen(str));
	}
	if (add_dst) {
		str = rc_vmem2str(sl->dst->a.vstr);
		if (str == NULL)
			goto oom;
		add_fqdn_db(str, strlen(str));
	}
	str = rc_vmem2str(sl->sl_index);
	if (str == NULL)
		goto oom;
	sp_queue_add(str, sl->src, sl->dst);
	return 0;
oom:
	SPMD_PLOG(SPMD_L_INTERR,
	    "Out of memory queueing FQDN selector %.*s; refusing to start "
	    "with an incomplete SPD", (int)sl->sl_index->l, sl->sl_index->s);
	return -1;
}

/*
 * main initilization function, maybe called by main()
 */
int
spmd_pfkey_init(void)
{
	struct rcf_selector *sl_head = NULL;
	struct rcf_selector *sl = NULL;
	int spd_add_skip = 0;
	struct rc_addrlist *rcals = NULL, *rcald = NULL;
	struct task *t = NULL;
	int resolver_off;

	memset(&pfkey_container, 0, sizeof(pfkey_container));
	memset(&pfkey_callback, 0, sizeof(pfkey_callback));
	/* set callback */
	pfkey_callback.cb_spdadd = &spmd_pfkey_spdadd_cb;
	pfkey_callback.cb_spdupdate = &spmd_pfkey_spdupdate_cb;
	pfkey_callback.cb_spddelete = &spmd_pfkey_spddelete_cb;
	pfkey_callback.cb_spddelete2 = &spmd_pfkey_spddelete2_cb;
	pfkey_callback.cb_spdexpire = &spmd_pfkey_spdexpire_cb;
#ifdef __linux__
	pfkey_callback.cb_spddump = &spmd_pfkey_spddump_cb;
#endif

	/* stale-libracoon guard: the loaded .so's ABI version must match the
	 * header this spmd was built against (see RCPFK_ABI_VERSION). */
	if (rcpfk_abi_version() != RCPFK_ABI_VERSION) {
		SPMD_PLOG(SPMD_L_INTERR,
		    "libracoon ABI mismatch: spmd expects v%d, loaded "
		    "libracoon.so is v%d (stale install? reinstall lib "
		    "before spmd)",
		    RCPFK_ABI_VERSION, rcpfk_abi_version());
		return -1;
	}

	if (rcpfk_init(&pfkey_container, &pfkey_callback) < 0) {
		SPMD_PLOG(SPMD_L_INTERR, "%s", pfkey_container.estr);
		return -1;
	}

	pfkey_sock = pfkey_container.so;

	if (rcf_get_selectorlist(&sl_head) < 0) {
		SPMD_PLOG(SPMD_L_INTERR,
			"Can't get Selector list in your configuration file");
		return -1;
	}

	resolver_off = (rcf_spmd_resolver() == RCT_BOOL_OFF) ? 1 : 0;
	/* set initial policy */
	for (sl = sl_head;sl;sl=sl->next) {
		spd_add_skip = 0;
		if (!sl->pl)
			continue;
		rcals = sl->src;
		rcald = sl->dst;

		if (rcals->type == RCT_ADDR_FQDN && rcald->type == RCT_ADDR_FQDN) {
			if (resolver_off&&!(spmd_nss & NSS_FILES)) {
				SPMD_PLOG(SPMD_L_INTERR,
					"FQDN(dst=%.*s, src=%.*s) specified int selector %.*s, "
					"but resolver OFF. disregard this SP.",
					(int)rcald->a.vstr->l, rcald->a.vstr->s,
					(int)rcals->a.vstr->l, rcals->a.vstr->s,
					(int)sl->sl_index->l, sl->sl_index->s);
				continue;
			}
			if (spmd_pfkey_init_fqdn_sp(sl, 1, 1) < 0) {
				rcf_free_selector(sl_head);
				return -1;	/* fail closed (RB-03) */
			}
			spd_add_skip=1;
		}
		else if (rcals->type == RCT_ADDR_FQDN && rcald->type == RCT_ADDR_INET) {
			if (resolver_off) {
				SPMD_PLOG(SPMD_L_INTERR,
					"FQDN(src=%.*s) specified in selector %.*s, "
					"but resolver OFF. disregard this SP.",
					(int)rcals->a.vstr->l, rcals->a.vstr->s,
					(int)sl->sl_index->l, sl->sl_index->s);
				continue;
			}
			if (spmd_pfkey_init_fqdn_sp(sl, 1, 0) < 0) {
				rcf_free_selector(sl_head);
				return -1;	/* fail closed (RB-03) */
			}
			spd_add_skip=1;
		}
		else if (rcals->type == RCT_ADDR_INET && rcald->type == RCT_ADDR_FQDN) {
			if (resolver_off) {
				SPMD_PLOG(SPMD_L_INTERR,
					"FQDN(dst=%.*s) specified in selector %.*s,"
					"but resolver OFF. disregard this SP.",
					(int)rcald->a.vstr->l, rcald->a.vstr->s,
					(int)sl->sl_index->l, sl->sl_index->s);
				continue;
			}
			if (spmd_pfkey_init_fqdn_sp(sl, 0, 1) < 0) {
				rcf_free_selector(sl_head);
				return -1;	/* fail closed (RB-03) */
			}
			spd_add_skip=1;
		}
		else if (rcals->type == RCT_ADDR_MACRO && rcald->type == RCT_ADDR_MACRO) {
			SPMD_PLOG(SPMD_L_INTERR,
				  "Not supported: both src and dst are macro (selector=%.*s)",
				  (int)sl->sl_index->l, sl->sl_index->s);
			return -1; /* XXX we have to support this. */
			spd_add_skip=1;
		}

		if (sl->pl != NULL) {
			rcals = sl->pl->my_sa_ipaddr;
			rcald = sl->pl->peers_sa_ipaddr;

			if ((rcals != NULL && rcs_is_addr_wildcard(rcals))
			    || (rcald != NULL && rcs_is_addr_wildcard(rcald)))
				spd_add_skip=1;
		}

		/* if the remote uses an addresspool don't add to spd now
		   XXX IKEv1 address pool? */
		struct rcf_remote *rm = NULL;

		if (sl->pl && sl->pl->rm_index &&
		    rcf_get_remotebyindex(sl->pl->rm_index, &rm) == 0 && rm) {
			if (rm->ikev2 && rm->ikev2->addresspool)
				spd_add_skip = 1;
			rcf_free_remote(rm);
		} else if (rcf_default_head &&
		    rcf_default_head->remote &&
		    rcf_default_head->remote->ikev2 &&
		    rcf_default_head->remote->ikev2->addresspool) {
			spd_add_skip = 1;
		}

		if (spd_add_skip) {
			continue;
		}
		if (spmd_nonfqdn_sp_add(sl) < 0) {
			continue;
		}
	}

#ifdef __linux__
	/* Rebuild slid<->spid for policies a previous spmd left in the
	 * kernel (spmd never flushes on exit). Fresh table + populated
	 * SPD otherwise logs "No spid_data entry" for every add/delete
	 * after a restart. */
	{
		struct rcpfk_msg rc;

		memset(&rc, 0, sizeof(rc));
		rc.so = pfkey_sock;
		if (rcpfk_send_spddump(&rc) < 0)
			SPMD_PLOG(SPMD_L_INTERR,
			    "rsync: kernel SPD dump failed: %s", rc.estr);
	}
#endif

	rcf_free_selector(sl_head);

	/* register task */
	t = task_alloc(0);
	t->fd = pfkey_sock; /* == rc->so */
	t->msg = &pfkey_container;
	t->func = spmd_pfkey_receiver;
	task_list_add(t, &spmd_task_root->read);
	return 0;
}

/*
 * PF_KEY socker receiver glue
 */
static int
spmd_pfkey_receiver(struct task *t)
{
	struct task *newt = NULL;

	/* just discard */
	rcpfk_handler((struct rcpfk_msg *)t->msg);

	/* re-add myself */
	newt = task_alloc(0);
	newt->fd = t->fd;
	newt->msg = t->msg;
	newt->flags = t->flags;
	newt->func = t->func;
	task_list_add(newt, &spmd_task_root->read);

	return 0;
}

/*
 * add only non-FQDN policies
 * this should be called by spmd_pfkey_init() only.
 * (it means that it is called once at spmd starting.)
 */
static int
spmd_nonfqdn_sp_add(struct rcf_selector *sl)
{
	struct rcf_policy *pl = NULL;
	struct rc_addrlist *al = NULL;
	struct rc_addrlist *ipal = NULL;
	struct rc_addrlist *ipal_tmp = NULL;
	struct rcpfk_msg *rc = NULL;
	int ret;
	int urgent = 1;
	sa_family_t af = AF_UNSPEC;
	in_port_t src_port = RC_PORT_ANY, dst_port = RC_PORT_ANY;

	if (!sl->pl) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't get Selector list");
		return -1;
	}
	pl = sl->pl;

	if (pl->install != RCT_BOOL_ON) {
		SPMD_PLOG(SPMD_L_DEBUG, "No install for (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		return 0;
	}

	rc = spmd_alloc_rcpfk_msg();
	if (!rc) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		return -1;
	}

	/* set policy lifetime */
	rc->lft_hard_time = 0; /* at init time */

	rc->flags = 0;

	if (set_pltype(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			 "Can't set policy type, check your configuration file (selector=%.*s)",
			 (int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}
	if (rc->pltype != RCT_ACT_AUTO_IPSEC) {
		rc->samode = RCT_IPSM_TRANSPORT;
		goto set_selectors;
	}

	if (!sl->pl->ips) {
		return -1;
	}

	/* check rcf_ipsec{} sa_* set or NULL */
	if (set_satype(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			"Can't set suitable SA type, check your configuration file (selector=%.*s)",
			(int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}

	/* set rc->samode; tunnel or transport */
	if (set_samode(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			"Can't set suitable SA mode, check your configuration file (selector=%.*s)",
			(int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}

	/* set rc->ipsec_level */
	if (set_ipsec_level(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			"Can't set suitable ipsec_level, check your configuration file (selector=%.*s)",
			(int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}

	if (rc->samode == RCT_IPSM_TUNNEL &&
	    (!pl->my_sa_ipaddr || !pl->peers_sa_ipaddr)) {
		/* An UNPINNED tunnel (no my_sa_ipaddr
		 * and/or peers_sa_ipaddr) has no static endpoints to put in
		 * the SPD template: its endpoints are the IKE_SA's, which
		 * may move (RFC 5685 redirect).  iked installs the policy
		 * pair with the negotiated endpoints via spmif POLICY ADD
		 * when the child matures (and removes it with the child),
		 * exactly as for peers_sa_ipaddr IP_RW. */
		SPMD_PLOG(SPMD_L_INFO, "tunnel endpoints unpinned; policy is "
			"installed by iked per child SA (policy=%.*s)",
			(int)pl->pl_index->l, pl->pl_index->s);
		spmd_rcpfk_cont_sock_free(rc);
		return 0;
	}
	if (rc->samode == RCT_IPSM_TUNNEL ||
	    rc->samode == RCT_IPSM_TRANSPORT) {
		if (!pl->my_sa_ipaddr) {
			SPMD_PLOG(SPMD_L_INTERR, "No my_sa_ipaddr, check your configuration file (policy=%.*s)", 
				(int)pl->pl_index->l, pl->pl_index->s);
			goto err;
		}
		if (!pl->peers_sa_ipaddr) {
			SPMD_PLOG(SPMD_L_INTERR, "No peers_sa_ipaddr, check your configuration file (policy=%.*s)",
				(int)pl->pl_index->l, pl->pl_index->s);
			goto err;
		}
		/* set the source address of the sa */
		/* always single entry */
		if (sl->direction == RCT_DIR_OUTBOUND)
			al = pl->my_sa_ipaddr;
		else
			al = pl->peers_sa_ipaddr;
		switch (al->type) {
		case RCT_ADDR_MACRO:  /* XXX IP_ANY */
			if(rcs_getaddrlistbymacro(al->a.vstr, &ipal) != 0 || ipal == NULL)
			{
			    SPMD_PLOG(SPMD_L_INTERR,
				    "my_sa_ipaddr macro expansion failure (policy=%.*s)",
				    (int)pl->pl_index->l, pl->pl_index->s);
			    goto err;
			}
			rc->sa_src = rcs_sadup(ipal->a.ipaddr);
			rcs_free_addrlist(ipal);
			ipal = NULL;
			break;
		case RCT_ADDR_INET:
			rc->sa_src = rcs_sadup(al->a.ipaddr);
			break;
		case RCT_ADDR_FQDN:
			SPMD_PLOG(SPMD_L_INTERR, 
				  "FQDN is not supported as an SA endpoint, check your configuration file (policy=%.*s)", 
				  (int)pl->pl_index->l, pl->pl_index->s);
			goto err;
			break; /* never reach */
		default:
			SPMD_PLOG(SPMD_L_INTERR,
				  "Unknown address type in my_sa_ipaddr, check your configuration file (policy=%.*s)",
				  (int)pl->pl_index->l, pl->pl_index->s);
			goto err;
			break; /* never reach */
		}
		/* set the destination address of the sa */
		/* always single entry */
		if (sl->direction == RCT_DIR_INBOUND)
			al = pl->my_sa_ipaddr;
		else
			al = pl->peers_sa_ipaddr;
		switch (al->type) {
		case RCT_ADDR_MACRO: /* XXX IP_ANY */
			if(rcs_getaddrlistbymacro(al->a.vstr, &ipal) != 0 || ipal == NULL)
			{
			    SPMD_PLOG(SPMD_L_INTERR,
				    "peers_sa_ipaddr macro expansion failure (policy=%.*s)",
				    (int)pl->pl_index->l, pl->pl_index->s);
			    goto err;
			}
			rc->sa_dst = rcs_sadup(ipal->a.ipaddr);
			rcs_free_addrlist(ipal);
			ipal = NULL;
			break;
		case RCT_ADDR_INET:
			rc->sa_dst = rcs_sadup(al->a.ipaddr);
			break;
		case RCT_ADDR_FQDN:
			SPMD_PLOG(SPMD_L_INTERR, 
				"FQDN is not supported as an SA endpoint, check your configuration file (policy=%.*s)", 
				(int)pl->pl_index->l, pl->pl_index->s);
			goto err;
			break; /* never reach */
		default:
			SPMD_PLOG(SPMD_L_INTERR,
				"Unknown address type in peers_sa_ipaddr, check your configuration file (policy=%.*s)",
				(int)pl->pl_index->l, pl->pl_index->s);
			goto err; /* never reach */
		}
	}

    set_selectors:
	if (!sl->src || !sl->dst) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector src or/and dst address(es) (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}
	al = sl->src; /* do we need to care multiple entries? - NO, but FQDN/MACRO OK*/
	switch (al->type) {
	case RCT_ADDR_MACRO:
		if ((rcs_is_addr_any(al) || rcs_is_addr_rw(al)) &&
		    sl->dst->type == RCT_ADDR_INET && sl->dst->a.ipaddr) {
			/* the macro takes its family from the numeric dst
			 * (a MACRO dst has no a.ipaddr: a.vstr shares it) */
			af = sl->dst->a.ipaddr->sa_family;
		} else {
			SPMD_PLOG(SPMD_L_INTERR,
				"macro %.*s not supported, check your configuration file (selector=%.*s)",
				(int)al->a.vstr->l, al->a.vstr->s,
				(int)sl->sl_index->l, sl->sl_index->s);
			goto err;
		}
		rcs_getaddrlistbymacro(al->a.vstr, &ipal);
		for (ipal_tmp=ipal;ipal_tmp;ipal_tmp=ipal_tmp->next) {
			if (af==ipal_tmp->a.ipaddr->sa_family)
				break;
		}
		if (ipal_tmp == NULL) {
			SPMD_PLOG(SPMD_L_INTERR,
				"macro %.*s has no address of the selector family (selector=%.*s)",
				(int)al->a.vstr->l, al->a.vstr->s,
				(int)sl->sl_index->l, sl->sl_index->s);
			goto err;
		}
		/* Set the port */
		switch (af) {
		case AF_INET:
			src_port = htons(al->port);
			((struct sockaddr_in *)ipal_tmp->a.ipaddr)->sin_port = src_port;
			break;
		case AF_INET6:
			src_port = htons(al->port);
			((struct sockaddr_in6 *)ipal_tmp->a.ipaddr)->sin6_port = src_port;
			break;
		default:
		SPMD_PLOG(SPMD_L_INTERR, "Unknown address family, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
			goto err;
		}
		rc->sp_src = rcs_sadup(ipal_tmp->a.ipaddr);
		rcs_free_addrlist(ipal);
		ipal = NULL;
		ipal_tmp = NULL;
		break;
	case RCT_ADDR_INET:
		rc->sp_src = rcs_sadup(al->a.ipaddr);
		break;
	case RCT_ADDR_FQDN:
		/* this type have to be filtered out by spmd_pfkey_init() */
		SPMD_PLOG(SPMD_L_INTERR, "FQDN macro is not supported in selector source address (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err; /* XXX */
		break; /* never reach */
	default:
		SPMD_PLOG(SPMD_L_INTERR, "Unknown address macro in selector source address (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
		break; /* never reach */
	}
	/* AS-01: a macro/numeric src carries its parsed prefix; reject one
	 * outside the resolved source address family (e.g. an IPv4 src with
	 * a /64 prefix) BEFORE narrowing it into the uint8_t pref_src. */
	if (!rcs_prefixlen_ok(rc->sp_src, sl->src->prefixlen)) {
		SPMD_PLOG(SPMD_L_INTERR,
			"prefixlen %d invalid for the source address family (selector=%.*s)",
			sl->src->prefixlen, (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}
	rc->pref_src = (uint8_t)sl->src->prefixlen;

	al = sl->dst; /* do we need to care multiple entries? - ditto */
	switch (al->type) {
	case RCT_ADDR_MACRO:
		/* the source was resolved above (rc->sp_src): take the
		 * family from it, since a MACRO src has no a.ipaddr */
		if ((rcs_is_addr_any(al) || rcs_is_addr_rw(al)) &&
		    rc->sp_src != NULL) {
			af = rc->sp_src->sa_family;
		} else {
			SPMD_PLOG(SPMD_L_INTERR,
				"macro %.*s not supported, check your configuration file (selector=%.*s)",
				(int)al->a.vstr->l, al->a.vstr->s,
				(int)sl->sl_index->l, sl->sl_index->s);
			goto err;
		}
		rcs_getaddrlistbymacro(al->a.vstr, &ipal);
		for (ipal_tmp=ipal;ipal_tmp;ipal_tmp=ipal_tmp->next) {
			if (af==ipal_tmp->a.ipaddr->sa_family)
				break;
		}
		if (ipal_tmp == NULL) {
			SPMD_PLOG(SPMD_L_INTERR,
				"macro %.*s has no address of the selector family (selector=%.*s)",
				(int)al->a.vstr->l, al->a.vstr->s,
				(int)sl->sl_index->l, sl->sl_index->s);
			goto err;
		}
		/* Set the port */
		switch (af) {
		case AF_INET:
			dst_port = htons(al->port);
			((struct sockaddr_in *)ipal_tmp->a.ipaddr)->sin_port = dst_port;
			break;
		case AF_INET6:
			dst_port = htons(al->port);
			((struct sockaddr_in6 *)ipal_tmp->a.ipaddr)->sin6_port = dst_port;
			break;
		default:
		SPMD_PLOG(SPMD_L_INTERR, "Unknown address family, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
			goto err;
		}
		rc->sp_dst = rcs_sadup(ipal_tmp->a.ipaddr);
		rcs_free_addrlist(ipal);
		ipal = NULL;
		ipal_tmp = NULL;
		break;
	case RCT_ADDR_INET:
		rc->sp_dst = rcs_sadup(al->a.ipaddr);
		break;
	case RCT_ADDR_FQDN:
		/* this type have to be filtered out by spmd_pfkey_init() */
		SPMD_PLOG(SPMD_L_INTERR, "FQDN macro is not supported in selector dstination address (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err; /* XXX */
		break; /* never reach */
	default:
		SPMD_PLOG(SPMD_L_INTERR, "Unknown address macro in selector dstination address (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
		break; /* never reach */
	}
	/* AS-01: the same family bound for the destination prefix (a MACRO
	 * dst such as IP_ANY/IP_RW resolves its family from the source) */
	if (!rcs_prefixlen_ok(rc->sp_dst, sl->dst->prefixlen)) {
		SPMD_PLOG(SPMD_L_INTERR,
			"prefixlen %d invalid for the destination address family (selector=%.*s)",
			sl->dst->prefixlen, (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}
	rc->pref_dst = (uint8_t)sl->dst->prefixlen;

	if (set_ul_proto(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't set upper layer protocol, check your configuration(selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	if (set_tagname(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't set tag name, check your configuration(selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	if (set_dir(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't set direction, check your configuration (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	if (set_reqid(sl, rc)<0) {
		 SPMD_PLOG(SPMD_L_INTERR, "Can't set reqid, check your configuration (selector=%.*s)",
			   (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	if (set_mark_ifid(sl, rc)<0) {
		 SPMD_PLOG(SPMD_L_INTERR, "Can't set mark/if_id, check your configuration (selector=%.*s)",
			   (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	/* at spmd starting time(== this time),
	 * we set urgent=1
	 * because we may send a lot of spdupdate messages to the kernel.
	 * this will cause the pfkey socket buffer to overflow before reading these response.
	 */
	ret = spmd_spd_update(sl, rc, urgent); /* urgent == 1 */
	if (ret<0) {
		SPMD_PLOG(SPMD_L_INTERR, "Maybe can't set SP: selector=%.*s", (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}
	spmd_free_rcpfk_msg(rc);

	return 0;
err:
	if (ipal)
		rcs_free_addrlist(ipal);	/* a macro list not yet consumed */
	spmd_free_rcpfk_msg(rc);
	return -1;
}

/************************************************************************
 * PF_KEY operations
 ************************************************************************/
#ifdef __linux__
/*
 * IP_IPSEC_POLICY bypass is EOPNOTSUPP on Linux. Install XFRM allow
 * policies for IKE UDP 500/4500 between the SA endpoints so IKE_AUTH
 * is not captured by the tunnel/transport SPD that POLICY ADD just
 * installed (same handshake). Cached so the FWD retry and the inbound
 * leg of one POLICY ADD do not reinstall; failures are logged.
 */
#define SPMD_BYPASS_MAX 64

struct spmd_bypass_key {
	sa_family_t family;
	uint8_t dir;
	uint16_t sport;
	uint16_t dport;
	uint8_t src[16];
	uint8_t dst[16];
};

static struct spmd_bypass_key spmd_bypass_cache[SPMD_BYPASS_MAX];
static unsigned int spmd_bypass_ncache;

static void
spmd_bypass_key_fill(struct spmd_bypass_key *k, const struct sockaddr *src,
    const struct sockaddr *dst, uint8_t dir, uint16_t sport, uint16_t dport)
{
	const uint8_t *s;
	size_t alen;

	memset(k, 0, sizeof(*k));
	k->family = src->sa_family;
	k->dir = dir;
	k->sport = sport;
	k->dport = dport;
	alen = (k->family == AF_INET6) ? 16 : 4;
	if (k->family == AF_INET) {
		s = (const void *)&((const struct sockaddr_in *)src)->sin_addr;
	} else {
#ifdef INET6
		s = (const void *)&((const struct sockaddr_in6 *)src)->sin6_addr;
#else
		s = NULL;
#endif
	}
	if (s)
		memcpy(k->src, s, alen);
	/* dst is always the same family as src on this path */
	alen = (dst->sa_family == AF_INET6) ? 16 : 4;
	if (k->family == AF_INET) {
		s = (const void *)&((const struct sockaddr_in *)dst)->sin_addr;
	} else {
#ifdef INET6
		s = (const void *)&((const struct sockaddr_in6 *)dst)->sin6_addr;
#else
		s = NULL;
#endif
	}
	if (s)
		memcpy(k->dst, s, alen);
}

static int
spmd_bypass_cached(const struct spmd_bypass_key *k)
{
	unsigned int i;

	for (i = 0; i < spmd_bypass_ncache; i++) {
		if (memcmp(&spmd_bypass_cache[i], k, sizeof(*k)) == 0)
			return 1;
	}
	return 0;
}

static void
spmd_bypass_add(const struct spmd_bypass_key *k)
{
	if (spmd_bypass_ncache >= SPMD_BYPASS_MAX)
		return;
	spmd_bypass_cache[spmd_bypass_ncache++] = *k;
}

static void
spmd_sa_setport(struct sockaddr *sa, uint16_t port)
{
	if (sa == NULL)
		return;
	if (sa->sa_family == AF_INET)
		((struct sockaddr_in *)sa)->sin_port = htons(port);
#ifdef INET6
	else if (sa->sa_family == AF_INET6)
		((struct sockaddr_in6 *)sa)->sin6_port = htons(port);
#endif
}

static int
spmd_ike_bypass_one(struct sockaddr *src, struct sockaddr *dst,
    uint8_t dir, uint16_t sport, uint16_t dport)
{
	struct spmd_bypass_key k;
	struct rcpfk_msg *b;
	int ret;

	if (src == NULL || dst == NULL)
		return -1;
	spmd_bypass_key_fill(&k, src, dst, dir, sport, dport);
	if (spmd_bypass_cached(&k))
		return 0;

	b = spmd_alloc_rcpfk_msg();
	if (b == NULL)
		return -1;
	b->pltype = RCT_ACT_NONE;
	/* no SA behind a bypass, but the PF_KEY SPDADD/SPDUPDATE builder
	 * still emits SA2 and rct2pfk_samode() errx()s on 0: on the Linux
	 * pfkey backend spmd died at start-up with "samode=0 not
	 * supported".  Same choice as spmd_spd_add() for non-IPsec rows. */
	b->samode = RCT_IPSM_TRANSPORT;
	b->dir = dir;
	b->ul_proto = IPPROTO_UDP;
	b->sp_src = rcs_sadup(src);
	b->sp_dst = rcs_sadup(dst);
	if (b->sp_src == NULL || b->sp_dst == NULL) {
		spmd_free_rcpfk_msg(b);
		return -1;
	}
	spmd_sa_setport(b->sp_src, sport);
	spmd_sa_setport(b->sp_dst, dport);
	b->pref_src = (src->sa_family == AF_INET6) ? 128 : 32;
	b->pref_dst = (dst->sa_family == AF_INET6) ? 128 : 32;
	b->seq = pfkey_seq_next();
	ret = rcpfk_send_spdupdate(b);
	if (ret == 0) {
		/* read the ACK only: a queued multicast event must not be
		 * taken for the reply (rcpfk WAITREPLY) */
		b->flags |= PFK_FLAG_WAITREPLY;
		ret = rcpfk_handler(b);
	}
	if (ret != 0)
		SPMD_PLOG(SPMD_L_INTERR,
		    "IKE bypass %u->%u/%s %s->%s failed: %s",
		    sport, dport, dir == RCT_DIR_INBOUND ? "in" : "out",
		    rcs_sa2str_wop(src), rcs_sa2str_wop(dst),
		    b->estr[0] ? b->estr : "(no error detail)");
	else
		spmd_bypass_add(&k);
	spmd_free_rcpfk_msg(b);
	return ret;
}

static void
spmd_ike_bypass(struct sockaddr *local, struct sockaddr *remote)
{
	/* RFC 3947: IKE may stay on 500 or float 500<->4500. */
	static const struct {
		uint16_t sport;
		uint16_t dport;
	} pairs[] = {
		{ RC_PORT_IKE, RC_PORT_IKE },
		{ RC_PORT_IKE_NATT, RC_PORT_IKE_NATT },
		{ RC_PORT_IKE, RC_PORT_IKE_NATT },
		{ RC_PORT_IKE_NATT, RC_PORT_IKE },
	};
	size_t i;

	if (local == NULL || remote == NULL)
		return;
	for (i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
		(void)spmd_ike_bypass_one(remote, local, RCT_DIR_INBOUND,
		    pairs[i].sport, pairs[i].dport);
		(void)spmd_ike_bypass_one(local, remote, RCT_DIR_OUTBOUND,
		    pairs[i].sport, pairs[i].dport);
	}
}
#endif

/*
 * Create a SPDUPDATE task
 * NOTE : rc{seq, slid, ...} will be overwritten
 */
int
spmd_spd_update(struct rcf_selector *sl, struct rcpfk_msg *rc, int urgent)
{
	int ret = 0;
	int bound_new = 0;
	int bound_reused = 0;
	struct task *t = NULL;
#ifdef __linux__
	int need_fwd=0;
	struct rcpfk_msg *fwd_rc = NULL;

	/* Tunnel and transport SPDs both capture IKE on Linux
	 * (IP_IPSEC_POLICY is EOPNOTSUPP); bypass covers any mode. */
	if (rc->sa_src && rc->sa_dst)
		spmd_ike_bypass(rc->sa_src, rc->sa_dst);

	if ((rc->dir == RCT_DIR_INBOUND) &&  (rc->samode == RCT_IPSM_TUNNEL) &&
	    rc->sa_src && rc->sa_dst && rc->sp_src && rc->sp_dst) {
		/*
		 * Snapshot before send/handler: rcpfk_handler overwrites
		 * rc->sa_* and FWD would inherit the outbound tmpl
		 * (local→peer). Forwarded inner packets then miss the
		 * inbound SA (XfrmInTmplMismatch). FWD tmpl must match IN.
		 */
		fwd_rc = spmd_alloc_rcpfk_msg();
		if (!fwd_rc) {
			/* skip the FWD extra, keep the primary update (M5) */
			SPMD_PLOG(SPMD_L_INTERR, "Out of memory (FWD snapshot)");
			goto retry;
		}
		fwd_rc->dir = RCT_DIR_FWD;
		fwd_rc->pltype = rc->pltype;
		fwd_rc->satype = rc->satype;
		fwd_rc->samode = rc->samode;
		fwd_rc->ipsec_level = rc->ipsec_level;
		fwd_rc->reqid = rc->reqid;
		fwd_rc->mark = rc->mark;
		fwd_rc->mark_mask = rc->mark_mask;
		fwd_rc->if_id = rc->if_id;
		fwd_rc->flags = rc->flags;
		fwd_rc->ul_proto = rc->ul_proto;
		fwd_rc->lft_hard_time = rc->lft_hard_time;
		fwd_rc->sp_src = rcs_sadup(rc->sp_src);
		fwd_rc->pref_src = rc->pref_src;
		fwd_rc->sp_dst = rcs_sadup(rc->sp_dst);
		fwd_rc->pref_dst = rc->pref_dst;
		fwd_rc->sa_src = rcs_sadup(rc->sa_src);
		fwd_rc->sa_dst = rcs_sadup(rc->sa_dst);
		if (!fwd_rc->sp_src || !fwd_rc->sp_dst ||
		    !fwd_rc->sa_src || !fwd_rc->sa_dst) {
			/* snapshot incomplete; skip the FWD extra but
			 * keep the primary IN/OUT update (M5) */
			SPMD_PLOG(SPMD_L_INTERR, "Out of memory (FWD snapshot)");
			spmd_free_rcpfk_msg(fwd_rc);
			fwd_rc = NULL;
			need_fwd = 0;
			goto retry;
		}
		need_fwd = 1;
	}

retry:
#endif

#ifdef SPMD_DEBUG
	{
		struct sockaddr_storage src, dst;
		char shost[NI_MAXHOST];
		char dhost[NI_MAXHOST];
		char sserv[NI_MAXSERV];
		char dserv[NI_MAXSERV];
		ret = 0;

		memset(&src, 0, sizeof(src));
		memset(&dst, 0, sizeof(dst));

		ret = getnameinfo(rc->sp_src, SPMD_SALEN(rc->sp_src),
				  shost, sizeof(shost), sserv, sizeof(sserv),
						NI_NUMERICHOST|NI_NUMERICSERV);
		if (ret) {
			SPMD_PLOG(SPMD_L_INTERR, "Failed: getnameinfo(src):%s", strerror(errno));
		}
		ret = getnameinfo(rc->sp_dst, SPMD_SALEN(rc->sp_dst),
				  dhost, sizeof(dhost), dserv, sizeof(dserv),
				  		NI_NUMERICHOST|NI_NUMERICSERV);
		if (ret) {
			SPMD_PLOG(SPMD_L_INTERR, "Failed: getnameinfo(dst):%s", strerror(errno));
		}
		SPMD_PLOG(SPMD_L_DEBUG, "[SP UPDATE] SRC=[%s]:%s DST=[%s]:%s", shost, sserv, dhost, dserv);

	}
#endif
	/* This attempt has not inserted or rewritten a binding yet. A
	 * Linux FWD retry must not undo the primary. */
	bound_new = 0;
	bound_reused = 0;
	rc->seq = pfkey_seq_next();
	{
		/* RB-03/S6: without the seq->slid binding the kernel policy
		 * would be installed but never deletable by selector
		 * ("No spid_data entry"); do not send the update. */
		const char *sidx = rc_vmem2str(sl->sl_index);
		int sret;

		if (sidx == NULL) {
			SPMD_PLOG(SPMD_L_INTERR, "Out of memory binding "
			    "selector for SP update; not installed");
			goto bind_fail;
		}
#ifdef HAVE_SPDUPDATE_BUG
		sret = spid_data_add(rc->seq, sidx, rc->sp_src, rc->sp_dst);
#else
		sret = spid_data_add(rc->seq, sidx);
#endif
		if (sret < 0) {
			SPMD_PLOG(SPMD_L_INTERR, "Can't record spid binding "
			    "for selector %s; SP not installed", sidx);
			goto bind_fail;
		}
		/* sret == 0 is a fresh insert: drop it if the update is not
		 * sent. sret == 1 is either the same seq (no mutation) or
		 * the BSD triplet arm, which cleared spid and replaced seq.
		 * Restore that node. Do not delete it. */
		if (sret == 0)
			bound_new = 1;
		else
			bound_reused = 1;
	}
	rc->slid = 0; /* clear 0 */

	if (urgent) {
		ret = rcpfk_send_spdupdate(rc);
		if (ret<0) {
			/* Send never left. Drop the in-flight selector
			 * binding or a later delete targets a policy the
			 * kernel does not have. */
			if (bound_new)
				spid_data_del_by_seq(rc->seq);
			else if (bound_reused)
				spid_data_restore_triplet(rc->seq);
			goto fin;
		}
		rc->flags |= PFK_FLAG_WAITREPLY;
		ret = rcpfk_handler(rc);
	} else {
		t = task_alloc(0);
		if (!t) {
			/* rc not queued (rc->ptr stays NULL). Same rule
			 * as the urgent send failure: no update, no binding. */
			if (bound_new)
				spid_data_del_by_seq(rc->seq);
			else if (bound_reused)
				spid_data_restore_triplet(rc->seq);
			goto bind_fail;
		}
		t->fd = pfkey_sock;
		t->msg = rc;
		rc->ptr = t;
		t->func = spmd_pfkey_send_spdupdate;
		task_list_add(t, &spmd_task_root->write);
	}

#ifdef __linux__
	if (need_fwd && fwd_rc) {
		need_fwd = 0;
		rc = fwd_rc;
		goto retry;
	}
#endif

	goto fin;
bind_fail:
	ret = -1;

fin:
#ifdef __linux__
	/*
	 * Ownership (FU-PRE2): the caller owns only the rc it passed in;
	 * when !urgent and the update was queued, that rc belongs to the
	 * task (rc->ptr != NULL).  The FWD snapshot is ours: release it
	 * unless a write task now owns it - always after an urgent send,
	 * and on any failure before it was queued.
	 */
	if (fwd_rc && (urgent || fwd_rc->ptr == NULL))
		spmd_free_rcpfk_msg(fwd_rc);
#endif
	return ret;
}

/*
 * Task handler for sending SPDUPDATE.
 */
static int
spmd_pfkey_send_spdupdate(struct task *t)
{
        int ret = -1;
        struct rcpfk_msg *rc = NULL;

        rc = (struct rcpfk_msg *)t->msg;
	if (rc == NULL)
		return 0;

        ret = rcpfk_send_spdupdate(rc);
	if (ret < 0)
		spid_undo_queued(rc->seq);
        spmd_free_rcpfk_msg(rc);
	t->msg = NULL;

        return ret;
}

/*
 * Create SPDDELETE task
 */
static int
spmd_spd_delete(uint32_t spid, int urgent)
{
	struct rcf_selector *sl_head = NULL; /* dynamic */
	struct rcf_selector *sl = NULL;
	char *slid = NULL; /* dynamic */
	int found=0;	/* dynamic */
	size_t len=0;
	int ret = 0;
	struct rcpfk_msg *rc = NULL; /* dynamic */
	struct task *t = NULL; /* dynamic */

	rc = spmd_alloc_rcpfk_msg();
	if (!rc) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		ret = -1;	/* FU-PRE1: every err_fin is a failure */
		goto err_fin;
	}

	if (get_slid_by_spid(spid, &slid)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "No such a selector");
		ret = -1;
		goto err_fin;
	}

	if (rcf_get_selectorlist(&sl_head) < 0) {
		/* (sl is still NULL here: do not dereference it) */
		SPMD_PLOG(SPMD_L_INTERR, "Can't get selector list in your configuration file (spid=%u)",
			  spid);
		ret = -1;
		goto err_fin;
	}
	for (sl = sl_head;sl;sl=sl->next) {
		const char *sidx = rc_vmem2str(sl->sl_index);
		if (sidx == NULL) {
			/* scratch OOM (RB-03/S6): a skipped selector could be
			 * the target, so fail the delete loudly instead of
			 * reporting "not found" or deleting nothing */
			SPMD_PLOG(SPMD_L_INTERR, "Out of memory matching "
			    "selectors for spid(%u)", spid);
			rcf_free_selector(sl_head);
			ret = -1;
			goto err_fin;
		}
		len = strlen(sidx);
		if ( (len == strlen(sidx)) && (!strncmp(sidx, slid, len)) ) {
			if (!sl->pl) {
				SPMD_PLOG(SPMD_L_INTERR, "Can't get policy in your configuration file (selector=%.*s)",
					  (int)sl->sl_index->l, sl->sl_index->s);
				continue;
			}
			found = 1;
			set_pltype(sl, rc);
			if (rc->pltype == RCT_ACT_AUTO_IPSEC) {
				set_samode(sl, rc);
				set_satype(sl, rc);
			} else
				rc->samode = RCT_IPSM_TRANSPORT;
			set_dir(sl, rc);
			set_mark_ifid(sl, rc);	/* marked flow: del-by-index must match */
			break;
		}
	}
	rcf_free_selector(sl_head);
	if (!found) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't get selector suitable for spid(%u) in your configuration file", spid);
		ret = -1;
		goto err_fin;
	}

	rc->seq = pfkey_seq_next();
	rc->slid = spid;

	if (urgent) {
		ret = rcpfk_send_spddelete2(rc);
		if (ret<0) {
			SPMD_PLOG(SPMD_L_INTERR, "Failed to send spddelete2 message for spid(%u)", spid);
			ret = -1;
			goto err_fin;
		}
		rc->flags |= PFK_FLAG_WAITREPLY;
		ret = rcpfk_handler(rc);
		if (ret<0) {
			SPMD_PLOG(SPMD_L_INTERR, "Failed to receive spddelete2 response for spid(%u)", spid);
		}
		goto err_fin;
	} else {
		t = task_alloc(0);
		if (!t) {
			ret = -1;
			goto err_fin;
		}
		t->fd = pfkey_sock;
		t->msg = rc;
		rc->ptr = t;
		t->func = spmd_pfkey_send_spddelete;
		task_list_add(t, &spmd_task_root->write);
		goto fin;
	}

err_fin:
	if (rc)
		spmd_free_rcpfk_msg(rc);
fin:
	if (slid)
		spmd_free(slid);
	return ret;
}

/*
 * Create SPDDELETE task, delete only if after doing SPDGET on spid,
 * the returned data matches the other arguments
 */
static int
spmd_spd_match_delete(uint32_t spid, rc_type samode,
			struct addrinfo *sres, struct addrinfo *dres,
			int src_plen, int dst_plen, struct addrinfo *sa_sres,
			struct addrinfo *sa_dres, int urgent)
{
	struct rcf_selector *sl_head = NULL; /* dynamic */
	struct rcf_selector *sl = NULL;
	char *slid = NULL; /* dynamic */
	int found=0;	/* dynamic */
	size_t len=0;
	int ret = 0;
	struct rcpfk_msg *rc = NULL; /* dynamic */
	struct task *t = NULL; /* dynamic */
	int dodelete = 1;
	struct in_addr sin, rc_sin;
	struct in6_addr sin6, rc_sin6;

	rc = spmd_alloc_rcpfk_msg();
	if (!rc) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		goto err_fin;
	}

	if (get_slid_by_spid(spid, &slid)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "No such a selector");
		goto err_fin;
	}

	if (rcf_get_selectorlist(&sl_head) < 0) {
		/* (sl is still NULL here: do not dereference it) */
		SPMD_PLOG(SPMD_L_INTERR, "Can't get selector list in your configuration file (spid=%u)",
			  spid);
		ret = -1;
		goto err_fin;
	}
	for (sl = sl_head;sl;sl=sl->next) {
		const char *sidx = rc_vmem2str(sl->sl_index);
		if (sidx == NULL) {
			/* scratch OOM (RB-03/S6): a skipped selector could be
			 * the target, so fail the delete loudly instead of
			 * reporting "not found" or deleting nothing */
			SPMD_PLOG(SPMD_L_INTERR, "Out of memory matching "
			    "selectors for spid(%u)", spid);
			rcf_free_selector(sl_head);
			ret = -1;
			goto err_fin;
		}
		len = strlen(sidx);
		if ( (len == strlen(sidx)) && (!strncmp(sidx, slid, len)) ) {
			if (!sl->pl) {
				SPMD_PLOG(SPMD_L_INTERR, "Can't get policy in your configuration file (selector=%.*s)",
					  (int)sl->sl_index->l, sl->sl_index->s);
				continue;
			}
			found = 1;
			set_pltype(sl, rc);
			if (rc->pltype == RCT_ACT_AUTO_IPSEC) {
				set_samode(sl, rc);
				set_satype(sl, rc);
			} else
				rc->samode = RCT_IPSM_TRANSPORT;
			set_dir(sl, rc);
			set_mark_ifid(sl, rc);	/* marked flow: del-by-index must match */
			break;
		}
	}
	rcf_free_selector(sl_head);
	if (!found) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't get selector suitable for spid(%u) in your configuration file", spid);
		goto err_fin;
	}

	rc->seq = pfkey_seq_next();
	rc->slid = spid;

	/*
	 * The SPDGET reply decides dodelete below.  WAITREPLY makes the
	 * backend consume messages until the reply to this seq arrives;
	 * before it, whatever came first (e.g. another process's
	 * multicast policy event) was parsed into rc as the reply.
	 */
	ret = rcpfk_send_spdget(rc);
	if (ret<0) {
		SPMD_PLOG(SPMD_L_INTERR, "Failed to send spdget message for spid(%u)", spid);
		goto err_fin;
	}
	rc->flags |= PFK_FLAG_WAITREPLY;
	ret = rcpfk_handler(rc);
	if (ret<0) {
		SPMD_PLOG(SPMD_L_INTERR, "Failed to receive spdget response for spid(%u)", spid);
		goto err_fin;
	}

	if (rc->samode != samode ||
	    rc->sp_src == NULL || rc->sp_dst == NULL ||
	    rc->sp_src->sa_family != sres->ai_family ||
	    rc->sp_dst->sa_family != dres->ai_family)
		dodelete = 0;

	if (dodelete)
		if (samode == RCT_IPSM_TUNNEL &&
		    (rc->sa_src == NULL || rc->sa_dst == NULL ||
		     rc->sa_src->sa_family != sa_sres->ai_family ||
		     rc->sa_dst->sa_family != sa_dres->ai_family))
			dodelete = 0;
	if (dodelete) {
		switch (sres->ai_family) {
			case AF_INET:
				sin = ((struct sockaddr_in *)sres->ai_addr)->sin_addr;
				rc_sin = ((struct sockaddr_in *)rc->sp_src)->sin_addr;
				if (sin.s_addr != rc_sin.s_addr)
					dodelete = 0;
				sin = ((struct sockaddr_in *)dres->ai_addr)->sin_addr;
				rc_sin = ((struct sockaddr_in *)rc->sp_dst)->sin_addr;
				if (sin.s_addr != rc_sin.s_addr)
					dodelete = 0;
			break;
			case AF_INET6:
				sin6 = ((struct sockaddr_in6 *)sres->ai_addr)->sin6_addr;
				rc_sin6 = ((struct sockaddr_in6 *)rc->sp_src)->sin6_addr;
				if (!IN6_ARE_ADDR_EQUAL(&sin6, &rc_sin6))
					dodelete = 0;
				sin6 = ((struct sockaddr_in6 *)dres->ai_addr)->sin6_addr;
				rc_sin6 = ((struct sockaddr_in6 *)rc->sp_dst)->sin6_addr;
				if (!IN6_ARE_ADDR_EQUAL(&sin6, &rc_sin6))
					dodelete = 0;
			break;
		}
	}
	if (dodelete && (rc->pref_src != src_plen || rc->pref_dst != dst_plen))
		dodelete = 0;
	if (dodelete && (samode == RCT_IPSM_TUNNEL)) {
		switch (sa_sres->ai_family) {
			case AF_INET:
				sin = ((struct sockaddr_in *)sa_sres->ai_addr)->sin_addr;
				rc_sin = ((struct sockaddr_in *)rc->sa_src)->sin_addr;
				if (sin.s_addr != rc_sin.s_addr)
					dodelete = 0;
				sin = ((struct sockaddr_in *)sa_dres->ai_addr)->sin_addr;
				rc_sin = ((struct sockaddr_in *)rc->sa_dst)->sin_addr;
				if (sin.s_addr != rc_sin.s_addr)
					dodelete = 0;
			break;
			case AF_INET6:
				sin6 = ((struct sockaddr_in6 *)sa_sres->ai_addr)->sin6_addr;
				rc_sin6 = ((struct sockaddr_in6 *)rc->sa_src)->sin6_addr;
				if (!IN6_ARE_ADDR_EQUAL(&sin6, &rc_sin6))
					dodelete = 0;
				sin6 = ((struct sockaddr_in6 *)sa_dres->ai_addr)->sin6_addr;
				rc_sin6 = ((struct sockaddr_in6 *)rc->sa_dst)->sin6_addr;
				if (!IN6_ARE_ADDR_EQUAL(&sin6, &rc_sin6))
					dodelete = 0;
			break;
		}
	}
	/* send delete message if everything matches */
	if (dodelete) {
		if (urgent) {
			ret = rcpfk_send_spddelete2(rc);
			if (ret<0) {
				SPMD_PLOG(SPMD_L_INTERR, "Failed to send spddelete2 message for spid(%u)", spid);
				goto err_fin;
			}
			rc->flags |= PFK_FLAG_WAITREPLY;
			ret = rcpfk_handler(rc);
			if (ret<0) {
				SPMD_PLOG(SPMD_L_INTERR, "Failed to receive spddelete2 response for spid(%u)", spid);
			}
			goto err_fin;
		} else {
			t = task_alloc(0);
			if (!t) {
				ret = -1;
				goto err_fin;
			}
			t->fd = pfkey_sock;
			t->msg = rc;
			rc->ptr = t;
			t->func = spmd_pfkey_send_spddelete;
			task_list_add(t, &spmd_task_root->write);
			goto fin;
		}
	}

err_fin:
	if (rc)
		spmd_free_rcpfk_msg(rc);
fin:
	if (slid)
		spmd_free(slid);
	return ret;
}

/*
 * Task handler for sending SPDDELETE
 */
static int
spmd_pfkey_send_spddelete(struct task *t)
{
	int ret = -1;

	ret = rcpfk_send_spddelete2((struct rcpfk_msg *)t->msg);
	spmd_free_rcpfk_msg((struct rcpfk_msg *)t->msg);

	return ret;
}


/*
 * Flush all policies set by spmd
 * if urgent==1, we send PF_KEY messages directly (not via task module)
 */
int
spmd_spd_flush(int urgent)
{
	struct spid_data *sd = NULL, *sd_next = NULL;

	if (sd_top==NULL) {
		SPMD_PLOG(SPMD_L_DEBUG, "No flushing Security Policy");
		return 0;
	}

	SPMD_PLOG(SPMD_L_INFO, "Flushing Security Policies...");
	sd = sd_top;
	do {
		/* after calling spmd_spd_delete(urgent=1), sd will be free'd.
		 * so we have to store sd->next.*/
		sd_next = sd->next;
		if ( (sd->spid != 0) && (spmd_spd_delete(sd->spid, urgent)<0) ) {
			SPMD_PLOG(SPMD_L_INTERR, "Can't delete IPsec Security Policy: spid=%u", sd->spid);
		} else {
			SPMD_PLOG(SPMD_L_INFO, "spid=%u", sd->spid);
		}
		sd = sd_next;
	} while (sd);
	SPMD_PLOG(SPMD_L_INFO, "...Done.");

	return 0;
}

/*
 * Create a MIGRATE task
 */
int
spmd_migrate(struct rcf_selector *sl, struct rcpfk_msg *rc, int urgent)
{
	struct spid_data *sd;
	int ret = 0;
	struct task *t = NULL;

	for (sd = sd_top; sd; sd = sd->next) {
		size_t len = strlen(sd->slid);

		if ((len == sl->sl_index->l) &&
		    !strncmp(sd->slid, sl->sl_index->v, len))
			break;
	}
	if (!sd) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't find policy (sl_index=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		ret = -1;
		goto fin;
	}

	set_reqid(sl, rc);
	set_samode(sl, rc);
	set_satype(sl, rc);
	set_dir(sl, rc);
	/* an unmarked MIGRATE after a marked ADD would leave the kernel state
	 * and policy keyed differently; fail closed if the selector has no
	 * policy to carry the mark from. */
	if (set_mark_ifid(sl, rc) < 0) {
		ret = -1;
		goto fin;
	}

	rc->seq = pfkey_seq_next();
	rc->slid = sd->spid;

	if (sl->src->type != RCT_ADDR_INET ||
	    sl->dst->type != RCT_ADDR_INET) {
		ret = -1;
		goto fin;
	}
	if (!rcs_prefixlen_ok(sl->src->a.ipaddr, sl->src->prefixlen) ||
	    !rcs_prefixlen_ok(sl->dst->a.ipaddr, sl->dst->prefixlen)) {
		SPMD_PLOG(SPMD_L_INTERR,
			"selector prefix invalid for its address family (sl_index=%.*s)",
			(int)sl->sl_index->l, sl->sl_index->s);
		ret = -1;
		goto fin;
	}
	rc->sp_src = rcs_sadup(sl->src->a.ipaddr);
	rc->pref_src = (uint8_t)sl->src->prefixlen;
	rc->sp_dst = rcs_sadup(sl->dst->a.ipaddr);
	rc->pref_dst = (uint8_t)sl->dst->prefixlen;

	if (urgent) {
		ret = rcpfk_send_migrate(rc);
		if (ret < 0)
			goto fin;
		rc->flags |= PFK_FLAG_WAITREPLY;
		ret = rcpfk_handler(rc);
	} else {
		t = task_alloc(0);
		if (!t) {
			/* rc not queued: the caller still owns it */
			ret = -1;
			goto fin;
		}
		t->fd = pfkey_sock;
		t->msg = rc;
		rc->ptr = t;
		t->func = spmd_pfkey_send_migrate;
		task_list_add(t, &spmd_task_root->write);
	}

    fin:
	return ret;
}

/*
 * Task handler for sending MIGRATE.
 */
static int
spmd_pfkey_send_migrate(struct task *t)
{
	int ret = -1;
	struct rcpfk_msg *rc = NULL;

	rc = (struct rcpfk_msg *)t->msg;

	ret = rcpfk_send_migrate(rc);
	spmd_free_rcpfk_msg(rc);

	return ret;
}

/************************************************************************
 * PF_KEY Callback functions
 ************************************************************************/
/*
 * SPDADD callback
 */
static int
spmd_pfkey_spdadd_cb(struct rcpfk_msg *rc)
{


	/* Events for other processes' policies carry their seqs; binding
	 * them would miss and flood. Only bind seqs from our own ops. */
	if ((rc->flags & PFK_FLAG_EVENT) == 0)
		if (spid_data_update(rc->seq, rc->slid) >= 0) { /* returned rc->slid is spid */
#ifdef SPMD_DEBUG
			{
				char *slid = NULL;

				get_slid_by_spid(rc->slid, &slid); /* rc->slid is real spid */
				if (slid) {
					SPMD_PLOG(SPMD_L_DEBUG, "Updated: slid=%s, spid=%u", slid, rc->slid);
					spmd_free(slid);
				}
			}
#endif /* SPMD_DEBUG */
			return 0;
		}

	/* Fallback if we have not found a valid spid_data entry yet. */
	if (spmd_handle_external(rc) == 0)
		return 0;

	/* foreign policy or our op's own event: mapping is not required */
	SPMD_PLOG(SPMD_L_NOTICE, "No slid<->spid match (seq=%u spid=%u)",
	    rc->seq, rc->slid);
	return 0;

}

/*
 * SPDUPDATE callback
 */
static int
spmd_pfkey_spdupdate_cb(struct rcpfk_msg *rc)
{
	/* events carry another process's seq — skip seq bookkeeping */
	if ((rc->flags & PFK_FLAG_EVENT) == 0)
		spid_data_update(rc->seq, rc->slid); /* returned rc->slid is spid */

#ifdef SPMD_DEBUG
	{
		char *slid = NULL;

		get_slid_by_spid(rc->slid, &slid); /* rc->slid is real spid */
		if (slid) {
			SPMD_PLOG(SPMD_L_DEBUG, "Updated: slid=%s, spid=%u", slid, rc->slid);
			spmd_free(slid);
		}
	}
#endif /* SPMD_DEBUG */

	return 0;
}

/*
 * SPDDELETE calback
 */
static int
spmd_pfkey_spddelete_cb(struct rcpfk_msg *rc)
{
#ifdef SPMD_DEBUG
	{
		char *slid = NULL;
		get_slid_by_spid(rc->slid, &slid);
		if (slid) {
			SPMD_PLOG(SPMD_L_DEBUG, "Delete: slid=%s, spid=%u", slid, rc->slid);
			spmd_free(slid);
		}
	}
#endif
	/* delete spid_data */
	spid_data_del_by_spid(rc->slid); /* rc->slid is real spid */

	return 0;
}

/*
 * SPDDELETE2 callback
 */
static int
spmd_pfkey_spddelete2_cb(struct rcpfk_msg *rc)
{
#ifdef SPMD_DEBUG
	{
		char *slid = NULL;
		get_slid_by_spid(rc->slid, &slid); /* rc->slid is real spid */
		if (slid) {
			SPMD_PLOG(SPMD_L_DEBUG, "Delete: slid=%s, spid=%u", slid, rc->slid);
			spmd_free(slid);
		}
	}
#endif
	/* delete spid_data */
	spid_data_del_by_spid(rc->slid); /* rc->slid is readl spid */

	return 0;
}

/*
 * SPDEXPIRE callback
 */
static int
spmd_pfkey_spdexpire_cb(struct rcpfk_msg *rc)
{
#ifdef SPMD_DEBUG
	{
		char *slid = NULL;
		get_slid_by_spid(rc->slid, &slid); /* rc->slid is real spid */
		if (slid) {
			SPMD_PLOG(SPMD_L_DEBUG, "Expired: slid=%s, spid=%u", slid, rc->slid);
			spmd_free(slid);
		}
	}
#endif
	/* delete spid_data */
	spid_data_del_by_spid(rc->slid); /* rc->slid is readl spid */

	return 0;
}


/************************************************************************
 * rcpfk_msg{} packing functions
 ************************************************************************/
/*
 * Allocate rcpfk_msg{} and set PF_KEY socket and seq.
 * (This have to be called after spmd_pfkey_init().
 */
struct rcpfk_msg *
spmd_alloc_rcpfk_msg(void)
{
	struct rcpfk_msg *rc = NULL;

	rc = spmd_calloc(sizeof(struct rcpfk_msg));
	if (!rc)
		return NULL;

	rc->so = pfkey_sock;
	rc->seq = pfkey_seq_next();

	return rc;
}

/*
 * Free sockaddr pointers in rcpfk_msg{}
 */
static void
spmd_rcpfk_cont_sock_free(struct rcpfk_msg *rc)
{
	if (!rc)
		return;

	if (rc->sa_src && (rc->sa_src != (void *)&rc->sa_src_storage)) {
		rc_free(rc->sa_src);
		rc->sa_src = NULL;
	}
	if (rc->sa_dst && (rc->sa_dst != (void *)&rc->sa_dst_storage)) {
		rc_free(rc->sa_dst);
		rc->sa_dst = NULL;
	}
	if (rc->sp_src && (rc->sp_src != (void *)&rc->sp_src_storage)) {
		rc_free(rc->sp_src);
		rc->sp_src = NULL;
	}
	if (rc->sp_dst && (rc->sp_dst != (void *)&rc->sp_dst_storage)) {
		rc_free(rc->sp_dst);
		rc->sp_dst = NULL;
	}

	return;
}

/*
 * Free rcpfk_msg{}
 */
void
spmd_free_rcpfk_msg(struct rcpfk_msg *rc)
{
	struct task *t;
	if (!rc)
		return;

	/* Avoid scheduled tasks getting access to free memory */
	t = rc->ptr;
	if (t)
		t->msg = NULL;

	spmd_rcpfk_cont_sock_free(rc);

	spmd_free(rc);

	return;
}

/*
 * Set satype in rcpfk_msg{}
 */
static int
set_satype(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	struct rcf_policy *pl = NULL;
	struct rcf_ipsec *ips = NULL;
	uint32_t satype = 0;

	if (!sl) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector");
		return -1;
	}
	if (!sl->pl) {
		SPMD_PLOG(SPMD_L_INTERR,
			"No policy found, check your configuration file (selector=%.*s)",
			(int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}
	pl = sl->pl;

	if (!sl->pl->ips) {
		SPMD_PLOG(SPMD_L_INTERR,
			"No IPsec info, check your configuration file (selector=%.*s)",
			(int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}
	ips = sl->pl->ips;


	/*** set rc->satype ***/
	if (ips->sa_ah) {
		satype |= SAT_AH;
	}
	if (ips->sa_esp) {
		satype |= SAT_ESP;
	}
	if (ips->sa_ipcomp) {
		satype |= SAT_IPCOMP;
	}
	if ( (satype&SAT_ESP) && !(satype&SAT_AH) && !(satype&SAT_IPCOMP) ) {
		rc->satype = RCT_SATYPE_ESP;
	} else if ( !(satype&SAT_ESP) && (satype&SAT_AH) && !(satype&SAT_IPCOMP) ) {
		rc->satype = RCT_SATYPE_AH;
	} else if ( !(satype&SAT_ESP) && !(satype&SAT_AH) && (satype&SAT_IPCOMP) ) {
		rc->satype = RCT_SATYPE_IPCOMP;
	} else if ( (satype&SAT_ESP) && (satype&SAT_AH) && !(satype&SAT_IPCOMP) ) {
		rc->satype = RCT_SATYPE_AH_ESP;
	} else if ( !(satype&SAT_ESP) && (satype&SAT_AH) && (satype&SAT_IPCOMP) ) {
		rc->satype = RCT_SATYPE_AH_IPCOMP;
	} else if ( (satype&SAT_ESP) && !(satype&SAT_AH) && (satype&SAT_IPCOMP) ) {
		rc->satype = RCT_SATYPE_ESP_IPCOMP;
	} else if ( (satype&SAT_ESP) && (satype&SAT_AH) && (satype&SAT_IPCOMP) ) {
		rc->satype = RCT_SATYPE_AH_ESP_IPCOMP;
	} else {
		SPMD_PLOG(SPMD_L_INTERR, "Unknown SA type");
		return -1;
	}

	/*** set ipsec_level ***/
	rc->ipsec_level = pl->ipsec_level;

	return 0;
}

/*
 * Set samode in rcpfk_msg{}
 */
static int
set_samode(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	struct rcf_policy *pl = NULL;

	if (!sl) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector");
		return -1;
	}
	if (!sl->pl) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "No policy found, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}
	pl = sl->pl;

	/*** set rc->samode (tunnel or transport) ***/
	rc->samode = pl->ipsec_mode;

	return 0;
}

/*
 * Set dir(ection) in rcpfk_msg{}
 */
static int
set_dir(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	if (!sl) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector");
		return -1;
	}

	/*** set rc->dir (direction) ***/
	rc->dir = sl->direction;

	return 0;
}

/*
 * Set upper layer protocol (ul) in rcpfk_msg{}
 */
static int
set_ul_proto(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	if (!sl) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector");
		return -1;
	}

	rc->ul_proto= sl->upper_layer_protocol;

	return 0;
}

/*
 * Set reqid in rcpfk_msg{}
 */
static int
set_reqid(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	if (!sl) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector");
		return -1;
	}

	rc->reqid = sl->reqid;

	return 0;
}

/*
 * Copy the XFRM flow-selector mark / if_id from the policy into rcpfk_msg.
 * The policy (not the SA) holds them (§4.1 config grammar); every kernel
 * policy op (SPDADD/UPDPOLICY, del-by-index, get, migrate) and the FWD
 * snapshot must carry the same mark/if_id or xfrm_policy_byid misses the
 * marked flow and the marked SA leaks (ESRCH / ENOENT).
 */
static int
set_mark_ifid(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	struct rcf_policy *pl;

	if (!sl || !sl->pl) {
		SPMD_PLOG(SPMD_L_INTERR, "No policy");
		return -1;
	}

	pl = sl->pl;
	rc->mark = pl->mark;
	rc->mark_mask = pl->mark_mask;
	rc->if_id = pl->if_id;

	return 0;
}

/*
 * Set tag_name in rcpfk_msg{}
 */
static int
set_tagname(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	if (!sl) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector");
		return -1;
	}
	if (!sl->tagged || !sl->tagged->l)
		return 0;
	if (sl->tagged->l >= sizeof(rc->tag_name))
		return -1;

	{
		const char *tag = rc_vmem2str(sl->tagged);
		if (tag == NULL)
			return -1;	/* scratch OOM: cannot set tag (RB-03) */
		strlcpy(rc->tag_name, tag, sizeof(rc->tag_name));
	}

	return 0;
}

/*
 * Set ipsec_level in rcpfk_msg{}
 */
static int
set_ipsec_level(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	struct rcf_policy *pl = NULL;

	if (!sl) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector");
		return -1;
	}
	if (!sl->pl) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "No policy found, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}
	pl = sl->pl;

	/*** set rc->ipsec_level ***/
	rc->ipsec_level = pl->ipsec_level;

	return 0;
}

/*
 * Set action/pltype in rcpfk_msg{}
 */
static int
set_pltype(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	struct rcf_policy *pl = NULL;

	if (!sl) {
		SPMD_PLOG(SPMD_L_INTERR, "No selector");
		return -1;
	}
	if (!sl->pl) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "No policy found, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}
	pl = sl->pl;

	/*** set rc->pltype ***/
	rc->pltype = pl->action;

	return 0;
}

/*
 * Fill the rcpfk_msg{} from the selector value
 * except for sp_src/sp_dst and prefix
 */
int
sl_to_rc_wo_addr(struct rcf_selector *sl, struct rcpfk_msg *rc)
{
	struct rcf_policy *pl = NULL;
	struct rc_addrlist *al = NULL;

	if (!sl->pl) {
		return -1;
	}
	pl = sl->pl;

	/*** set rc->lft_hardtime (policy lifetime) ***/
	rc->lft_hard_time = 0; /* at init time */

	/*** set rc->flags ***/
	rc->flags = 0;

	/*** set rc->ul_proto (upper layer protocol) ***/
	if (set_ul_proto(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "Can't set upper layer protocol, check your configuration(selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	/*** set rc->dir (direction) ***/
	if (set_dir(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "Can't set direction, check your configuration (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	/*** set rc->reqid ***/
	if (set_reqid(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "Can't set reqid, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	/*** set rc->mark / mark_mask / if_id (XFRM flow selector) ***/
	if (set_mark_ifid(sl, rc) < 0) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "Can't set mark/if_id, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		goto err;
	}

	/*** set rc->pltype ***/
	if (set_pltype(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			 "Can't set policy type, check your configuration file (selector=%.*s)",
			 (int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}
	if (rc->pltype != RCT_ACT_AUTO_IPSEC) {
		rc->samode = RCT_IPSM_TRANSPORT;
		return 0;
	}

	/*** set rc->satype ***/
	if (set_satype(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "Can't set suitable SA type, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}

	/*** set rc->samode (tunnel or transport) ***/
	if (set_samode(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "Can't set suitable SA mode, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}

	/*** set rc->ipsec_level ***/
	if (set_ipsec_level(sl, rc)<0) {
		SPMD_PLOG(SPMD_L_INTERR,
			  "Can't set suitable ipsec_level, check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		return -1;
	}

	/*** set rc->sa_src, rc->sa_dst ***/
	if (rc->samode == RCT_IPSM_TUNNEL ||
	    rc->samode == RCT_IPSM_TRANSPORT) {
		/* An unpinned endpoint is supplied by
		 * the caller (spmif POLICY ADD carries the SA endpoints), the
		 * same as a non-INET (macro) one below.  Erroring out here
		 * also freed rc under the shell.c caller, which ignores the
		 * return value. */
		if (!pl->my_sa_ipaddr || !pl->peers_sa_ipaddr) {
			rc->sa_src = NULL;
			rc->sa_dst = NULL;
			return 0;
		}
		al = pl->my_sa_ipaddr; /* always single entry */
		if (al->type == RCT_ADDR_INET) {
			rc->sa_src = rcs_sadup(al->a.ipaddr);
		} else {
			rc->sa_src = NULL; /* just ignore, caller must set this */
		}
		al = pl->peers_sa_ipaddr; /* always single entry */
		if (al->type == RCT_ADDR_INET) {
			rc->sa_dst = rcs_sadup(al->a.ipaddr);
		} else {
			rc->sa_dst = NULL; /* just ignore, caller must set this */
		}
	}

	return 0;

err:
	spmd_rcpfk_cont_sock_free(rc);
	return -1;
}

/************************************************************************
 * FQDN <-> SP inet address resolution
 ************************************************************************/
/*
 * Add a not yet resolved FQDN policy to sp_queue list
 * this have to be called after add_fqdn_db()
 */
static int
sp_queue_add(const char *sl_index, const struct rc_addrlist *src, const struct rc_addrlist *dst)
{
	struct sp_queue *spq = NULL, *new_spq = NULL, *spq_tmp = NULL;
	struct fqdn_list *fl = NULL;
	const char *fqdn_str = NULL;
	size_t fqdn_strlen = 0;

	spq = sp_queue_search(sl_index);
	if (spq) {
		return 0;
	}

	new_spq = (struct sp_queue *)spmd_calloc(sizeof(*new_spq));
	if (!new_spq) {
		goto err;
	}

	new_spq->sl_index = spmd_strdup(sl_index);
	if (!new_spq->sl_index) {
		goto err;
	}

	new_spq->src_type = src->type;
	if (new_spq->src_type == RCT_ADDR_FQDN) {
		fqdn_str = rc_vmem2str(src->a.vstr);
		if (fqdn_str == NULL)
			goto err;	/* scratch OOM (RB-03) */
		fqdn_strlen = strlen(fqdn_str);
		fl = find_fqdn_db(fqdn_str, fqdn_strlen);
		if (!fl) {
			goto err;
		}
		new_spq->src.src_fl = fl;
	} else if (new_spq->src_type == RCT_ADDR_INET) {
		new_spq->src.src_sa = rcs_sadup(src->a.ipaddr);
	} else { /* XXX */
		SPMD_PLOG(SPMD_L_INTERR, "Unknown macro in policy, check config!");
		goto err;
	}

	new_spq->dst_type = dst->type;
	if (new_spq->dst_type == RCT_ADDR_FQDN) {
		fqdn_str = rc_vmem2str(dst->a.vstr);
		if (fqdn_str == NULL)
			goto err;	/* scratch OOM (RB-03) */
		fqdn_strlen = strlen(fqdn_str);
		fl = find_fqdn_db(fqdn_str, fqdn_strlen);
		if (!fl) {
			goto err;
		}
		new_spq->dst.dst_fl = fl;
	} else if (new_spq->dst_type == RCT_ADDR_INET) {
		new_spq->dst.dst_sa = rcs_sadup(dst->a.ipaddr);
	} else { /* XXX */
		SPMD_PLOG(SPMD_L_INTERR, "Unknown macro in policy, check config!");
		goto err;
	}

	if (!sp_queue_top) {
		sp_queue_top = new_spq;
	} else {
		spq_tmp=sp_queue_top;
		while (spq_tmp->next)
			spq_tmp = spq_tmp->next;
		spq_tmp->next = new_spq;
	}

	return 0;
err:
	if (new_spq) {
		if (new_spq->sl_index) {
			spmd_free(new_spq->sl_index);
		}
		if (new_spq->src_type == RCT_ADDR_INET) {
			spmd_free(new_spq->src.src_sa);
		}
		if (new_spq->dst_type == RCT_ADDR_INET) {
			spmd_free(new_spq->dst.dst_sa);
		}
		spmd_free(new_spq);
	}
	return -1;
}

/*
 * Search a suitable sp_queue{} for sl_index
 */
static struct sp_queue *
sp_queue_search(const char *sl_index)
{
	struct sp_queue *spq = NULL;
	size_t len = 0;

	if (!sp_queue_top)
		return NULL;

	len = strlen(sl_index);
	for (spq=sp_queue_top;spq;spq=spq->next) {
		if ( (len == strlen(spq->sl_index)) && (!strncmp(spq->sl_index, sl_index, len)) )
			return spq;
	}

	return NULL;
}

#define DIR_SRC 1
#define DIR_DST 2
#define DIR_BOTH 3

static void
spmd_msg_update(struct rcf_selector *sl, struct sockaddr *src,
    struct sockaddr *dst, int dir)
{
	struct rcpfk_msg *rc;

	if (rcs_getsaport(src) == NULL) {
		SPMD_PLOG(SPMD_L_INTERR, "Unknown address family, "
			  "check your configuration file (selector=%.*s)",
			  (int)sl->sl_index->l, sl->sl_index->s);
		return;
	}

	rc = spmd_alloc_rcpfk_msg();
	if (rc == NULL) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		return;
	}
	sl_to_rc_wo_addr(sl, rc); /* build rc */
	rc->sp_src = rcs_sadup(src);
	rc->sp_dst = rcs_sadup(dst);
	if (rc->sp_src == NULL || rc->sp_dst == NULL) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		spmd_free_rcpfk_msg(rc);
		return;
	}
	if (dir & DIR_DST)
		*rcs_getsaport(rc->sp_src) = htons(sl->src->port);
	if (dir & DIR_SRC)
		*rcs_getsaport(rc->sp_dst) = htons(sl->dst->port);

	rc->pref_src = rc->pref_dst = rcs_getsaaddrlen(src);
	/* FU-PRE2: a failed, unqueued update is still ours to free */
	if (spmd_spd_update(sl, rc, 0) < 0 && rc->ptr == NULL)
		spmd_free_rcpfk_msg(rc);
}

/*
 * Update FQDN policies
 */
int
fqdn_sp_update(void)
{
	struct sp_queue *sp = NULL;
	struct rcf_selector *sl = NULL;
	struct fqdn_list *fl = NULL;
	struct fqdn_addr_list *fal_src0 = NULL, *fal_src = NULL;
	struct fqdn_addr_list *fal_dst0 = NULL, *fal_dst = NULL;
	sa_family_t af;

	if (!sp_queue_top)
		return 0;

	for (sp=sp_queue_top; sp; sp=sp->next) {
		if (sp->src_type == RCT_ADDR_FQDN) {
			fl = sp->src.src_fl;
			if (!fl)
				continue;
			fal_src0 = fl->fal;
			if (!fal_src0)
				continue;
		}
		if (sp->dst_type == RCT_ADDR_FQDN) {
			fl = sp->dst.dst_fl;
			if (!fl)
				continue;
			fal_dst0 = fl->fal;
			if (!fal_dst0)
				continue;
		}
		rcf_get_selector(sp->sl_index, &sl);
		if (!sl || !sl->pl)
			continue;
		if (sl->pl->install != RCT_BOOL_ON)
			continue;
		/* fill rc sa */
		if ( (!fal_src) && (sp->src_type==RCT_ADDR_INET) ) {
			af = sp->src.src_sa->sa_family;
			for (fal_dst=fal_dst0; fal_dst; fal_dst=fal_dst->next) {
				if (af != fal_dst->sa->sa_family)
					continue;
				spmd_msg_update(sl, sp->src.src_sa,
				    fal_dst->sa, DIR_DST);
			}
		}
		else {
			for (fal_src=fal_src0; fal_src; fal_src=fal_src->next) {
				af = fal_src->sa->sa_family;
				if ( (!fal_dst) && (sp->dst_type==RCT_ADDR_INET) ) {
					if (af != sp->dst.dst_sa->sa_family)
						continue;
					spmd_msg_update(sl, fal_src->sa,
					    sp->dst.dst_sa, DIR_SRC);
				}
				else {
					for (fal_dst=fal_dst0; fal_dst; fal_dst=fal_dst->next) {
						if (af != fal_dst->sa->sa_family)
							continue;
						spmd_msg_update(sl, fal_src->sa,
						    fal_dst->sa, DIR_BOTH);
					}
				}
			}
		}

		rcf_free_selector(sl);
	}

	return 0;
}

/************************************************************************
 *  SPID<->SLID list operations
 ************************************************************************/
/*
 * Get spid_data by seq number
 */
static int
spid_data_srch_by_seq(uint32_t seq, struct spid_data **sdp)
{
	struct spid_data *sd = NULL;

	*sdp = NULL;

	if (sd_top == NULL) {
		return 0;
	}

	sd = sd_top;
	while (sd) {
		if (sd->seq == seq) {
			*sdp = sd;
			break;
		}
		sd = sd->next;
	}

	return 0;
}

/*
 * Get spid_data by spid
 */
static int
spid_data_srch_by_spid(uint32_t spid, struct spid_data **sdp)
{
	struct spid_data *sd = NULL;

	*sdp = NULL;

	if (sd_top == NULL) {
		return 0;
	}

	sd = sd_top;
	while (sd) {
		if (sd->spid == spid) {
			*sdp = sd;
			break;
		}
		sd = sd->next;
	}

	return 0;
}

#ifdef HAVE_SPDUPDATE_BUG
static int
spid_data_srch_by_triplet(const char *slid,
		const struct sockaddr *sl_src,
		const struct sockaddr *sl_dst,
		struct spid_data **sdp)
{
	struct spid_data *sd = NULL;

	*sdp = NULL;

	if (sd_top == NULL) {
		return 0;
	}

	sd = sd_top;
	while (sd) {
		if ( (!strncmp(sd->slid, slid, strlen(sd->slid)))
		      && (!sockcmp(sd->src, sl_src))
		      && (!sockcmp(sd->dst, sl_dst)) ) {
			*sdp = sd;
			break;
		}
		sd = sd->next;
	}

	return 0;
}
#endif

/*
 * Get slid by (real) spid
 */
int
get_slid_by_spid(uint32_t spid, char **slidp)
{
	struct spid_data *sd = NULL;
	int ret = -1;

	*slidp = NULL;

	if (sd_top==NULL) {
		return ret;
	}

	if (spid == 0) { /* spid==0 is invalid (we assume spid==0 means not resolved real spid */
		return -1;
	}

	sd = sd_top;
	while (sd) {
		if (sd->spid == spid) {
			*slidp = spmd_strdup(sd->slid);
			ret = 0;
			break;
		}
		sd = sd->next;
	}

	return ret;
}

/*
 * Update SPID<->SLID list
 */
static int
spid_data_update(uint32_t seq, uint32_t spid)
{
	struct spid_data *another_sd = NULL;
	struct spid_data *sd = NULL;

	if (seq == 0 || spid == 0) {
		SPMD_PLOG(SPMD_L_INTERR, "Invalid argument: seq and/or spid is/are 0");
		return -1;
	}

	if (spid_data_srch_by_spid(spid, &another_sd)<0) {
		SPMD_PLOG(SPMD_L_DEBUG, "Not found spid_data (by spid) - No Problem");
	}
	if (another_sd) {
		SPMD_PLOG(SPMD_L_DEBUG,
			 "Already the same SP exists - It's not necessary to update the internal spid<->slid list");
	}

	if (spid_data_srch_by_seq(seq, &sd)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't find spid entry for seq(%u)", seq);
		return -1;
	}
	if (!sd) { /* NULL */
		SPMD_PLOG(SPMD_L_NOTICE, "No spid_data entry with this sequence (seq=%u, spid=%u).", seq, spid);
		return -1;
	}

	if (another_sd) { /* remove old added spii_data{} from list */
		spid_data_del(another_sd);
	}

	if (sd->spid == 0) {
		sd->spid = spid;
		sd->seq = 0;    /* by setting zero , this sd will be never updated */
#ifdef HAVE_SPDUPDATE_BUG
		sd->seq_rewritten = 0;
#endif
	} else {
		SPMD_PLOG(SPMD_L_INTERR, "Already bound slid(%s) to spid(%u), could not bind slid to new spid(%u)",
			sd->slid, sd->spid, spid);
		return -1; /* lib blocks this, never rearch here */
	}

	SPMD_PLOG(SPMD_L_DEBUG, "spid=%u mapped to slid=%s. (seq=%u)", spid, sd->slid, seq);

#ifdef SPMD_DEBUG
	spid_data_dump();
#endif /* SPMD_DEBUG */

	return 0;
}

/*
 * Register SPID<->SLID list
 * at this time, slid<->spid mapping is not resolved(just add to list), spid==0
 */
#ifdef HAVE_SPDUPDATE_BUG
/* *BSD doesn't keep SPID number after spdupdate.
 * we can't distinguish whether the SP entry is updated or not.
 * so we have to keep the src/dst addresses for looking up the same SP entry over spdupdate.
 */
static int
spid_data_add(uint32_t seq, const char *slid, struct sockaddr *sl_src, struct sockaddr *sl_dst)
{
	struct spid_data *sd = NULL;
	struct spid_data *td = NULL;
	char *p = NULL;

	if (!slid) {
		SPMD_PLOG(SPMD_L_INTERR, "argument slid is NULL");
		return -1;
	}
	if (!sl_src || !sl_dst) {
		SPMD_PLOG(SPMD_L_INTERR, "arguments sl_src and/or sl_dst: NULL");
		return -1;
	}
	if (spid_data_srch_by_seq(seq, &sd)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "spid lookup failed");
	}
	if (sd) {
		SPMD_PLOG(SPMD_L_INTERR, "spid already exists");
		return 1;
	}
	if (spid_data_srch_by_triplet(slid, sl_src, sl_dst, &sd)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "spid lookup failed");
	}
	if (sd) {
		SPMD_PLOG(SPMD_L_INTERR, "spid already exists");
		sd->prev_spid = sd->spid;
		sd->prev_seq = sd->seq;
		sd->seq_rewritten = 1;
		sd->spid = 0;
		sd->seq = seq;
		return 1;
	}

	sd = spmd_calloc(sizeof(struct spid_data));
	if (!sd) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		return -1;
	}

	p = spmd_strdup(slid);
	if (!p) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		spmd_free(sd);
		return -1;
	}

	sd->seq = seq;
	sd->slid = p;
	sd->spid = 0; /* initial */
	sd->src = rcs_sadup(sl_src);
	sd->dst = rcs_sadup(sl_dst);

	if (sd_top==NULL) {
		sd_top = sd;
	} else {
		td = sd_top;
		while (td->next) {
			td = td->next;
		}
		td->next = sd;
		sd->pre = td;
	}

	return 0;
}
#else
static int
spid_data_add(uint32_t seq, const char *slid)
{
	struct spid_data *sd = NULL;
	struct spid_data *td = NULL;
	char *p = NULL;

	if (!slid) {
		SPMD_PLOG(SPMD_L_INTERR, "argument slid is NULL");
		return -1;
	}
	if (spid_data_srch_by_seq(seq, &sd)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "spid lookup failed");
	}
	if (sd) {
		SPMD_PLOG(SPMD_L_INTERR, "spid already exists");
		return 1;
	}

	sd = spmd_calloc(sizeof(struct spid_data));
	if (!sd) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		return -1;
	}

	p = spmd_strdup(slid);
	if (!p) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		spmd_free(sd);
		return -1;
	}

	sd->seq = seq;
	sd->slid = p;
	sd->spid = 0; /* initial */

	if (sd_top==NULL) {
		sd_top = sd;
	} else {
		td = sd_top;
		while (td->next) {
			td = td->next;
		}
		td->next = sd;
		sd->pre = td;
	}

	return 0;
}
#endif /* NO_SPDUPDATE_BUG */

/* Add a new entry in one-step, when we already have slid and spid. */
static int
spid_data_add_complete(uint32_t spid, const char *slid)
{
	struct spid_data *sd = NULL;
	struct spid_data *td = NULL;
	char *p = NULL;

	if (!slid) {
		SPMD_PLOG(SPMD_L_INTERR, "argument slid is NULL");
		return -1;
	}

	sd = spmd_calloc(sizeof(struct spid_data));
	if (!sd) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		return -1;
	}

	p = spmd_strdup(slid);
	if (!p) {
		SPMD_PLOG(SPMD_L_INTERR, "Out of memory");
		spmd_free(sd);
		return -1;
	}

	sd->seq = 0; /* No update needed afterwards */
	sd->slid = p;
	sd->spid = spid;

	if (sd_top==NULL) {
		sd_top = sd;
	} else {
		td = sd_top;
		while (td->next) {
			td = td->next;
		}
		td->next = sd;
		sd->pre = td;
	}

	return 0;
}

/*
 * Delete an element from SPID<->SLID list
 */

#ifdef __linux__
/*
 * Kernel SPD re-sync (spmd restart): map a dumped policy index back to
 * its config slid. Match the MY_NET side: for in/fwd the kernel dst is
 * our network, for out the kernel src is. The peer side is dynamic
 * (CP lease or IP_RW) and never matches config. Socket/bypass and
 * proto-specific rows never match (ul_proto != ANY, index 0).
 */
static int
spmd_rsync_slid(const struct rcpfk_msg *rc, const char **slidp)
{
	struct rcf_selector *sl_head = NULL;
	struct rcf_selector *sl;

	if (slidp)
		*slidp = NULL;
	if (rc->ul_proto != RC_PROTO_ANY)
		return -1;
	if (rcf_get_selectorlist(&sl_head) < 0)
		return -1;

	for (sl = sl_head; sl; sl = sl->next) {
		const struct rc_addrlist *mine;
		uint8_t pref;

		if (!sl->pl || !sl->sl_index || !sl->src || !sl->dst)
			continue;
		switch (rc->dir) {
		case RCT_DIR_INBOUND:
		case RCT_DIR_FWD:
			if (sl->direction != RCT_DIR_INBOUND)
				continue;
			mine = sl->dst;
			pref = rc->pref_dst;
			break;
		case RCT_DIR_OUTBOUND:
			if (sl->direction != RCT_DIR_OUTBOUND)
				continue;
			mine = sl->src;
			pref = rc->pref_src;
			break;
		default:
			mine = NULL;
			pref = 0;
			break;
		}
		if (!mine || !mine->a.ipaddr)
			continue;
		/* FQDN sides never carry a.ipaddr; sockcmp rejects garbage.
		 * Macros (IP_RW/IP_ANY) are excluded by the type gate below,
		 * so no wildcard check is needed here.  IPv6 socks are typed
		 * RCT_ADDR_INET too (family lives in the sockaddr), so this
		 * gate needs no INET6 split. */
		if (mine->type != RCT_ADDR_INET)
			continue;
		if (mine->prefixlen != pref)
			continue;
		if (sockcmp(mine->a.ipaddr,
		    rc->dir == RCT_DIR_OUTBOUND ? rc->sp_src : rc->sp_dst) != 0)
			continue;
		if (slidp)
			*slidp = rc_vmem2str(sl->sl_index);
		rcf_free_selector(sl_head);
		return 0;
	}
	rcf_free_selector(sl_head);
	return -1;
}

static int
spmd_pfkey_spddump_cb(struct rcpfk_msg *rc)
{
	const char *slid = NULL;

	if (rc->slid == 0)	/* socket / bypass rows */
		return 0;
	if (spmd_rsync_slid(rc, &slid) < 0 || slid == NULL)
		return 0;
	SPMD_PLOG(SPMD_L_NOTICE, "rsync: slid=%s spid=%u", slid, rc->slid);
	if (spid_data_add_complete(rc->slid, slid) < 0)
		SPMD_PLOG(SPMD_L_INTERR, "rsync: failed to bind slid=%s spid=%u",
		    slid, rc->slid);
	return 0;
}
#endif /* __linux__ */

static int
spid_data_del(struct spid_data *sd)
{
	struct spid_data *pre_sd = NULL;
	struct spid_data *next_sd = NULL;

	if (!sd) {
		SPMD_PLOG(SPMD_L_INTERR, "Argument spid_data is NULL");
		return -1;
	}

	pre_sd = sd->pre;
	next_sd = sd->next;

	if (pre_sd)
		pre_sd->next = next_sd;

	if (next_sd)
		next_sd->pre = pre_sd;

	if (sd_top == sd)
		sd_top = next_sd;

	if (sd->slid)
		spmd_free(sd->slid);
#ifdef HAVE_SPDUPDATE_BUG
	if (sd->src)
		spmd_free(sd->src);
	if (sd->dst)
		spmd_free(sd->dst);
#endif
	spmd_free(sd);
	return 0;
}

/* Drop a seq binding that was inserted for an update that was never
 * queued or sent. seq 0 is the completed-node marker, not a live seq. */
static void
spid_data_del_by_seq(uint32_t seq)
{
	struct spid_data *sd = NULL;

	if (seq == 0)
		return;
	if (spid_data_srch_by_seq(seq, &sd) < 0 || sd == NULL)
		return;
	spid_data_del(sd);
}

/* Triplet reuse (HAVE_SPDUPDATE_BUG) cleared spid and replaced seq, then
 * returned 1. Put the previous values back if that update was not sent.
 * A same-seq return 1 did not set seq_rewritten; leave that node. */
static void
spid_data_restore_triplet(uint32_t seq)
{
#ifdef HAVE_SPDUPDATE_BUG
	struct spid_data *sd = NULL;

	if (seq == 0)
		return;
	if (spid_data_srch_by_seq(seq, &sd) < 0 || sd == NULL)
		return;
	if (!sd->seq_rewritten)
		return;
	sd->spid = sd->prev_spid;
	sd->seq = sd->prev_seq;
	sd->seq_rewritten = 0;
#else
	(void)seq;
#endif
}

/* Deferred send (spmd_pfkey_send_spdupdate) has no bound_new. A node
 * still at spid 0 for this seq was never installed. A rewritten triplet
 * is restored, not deleted. */
static void
spid_undo_queued(uint32_t seq)
{
	struct spid_data *sd = NULL;

	if (seq == 0)
		return;
	if (spid_data_srch_by_seq(seq, &sd) < 0 || sd == NULL)
		return;
#ifdef HAVE_SPDUPDATE_BUG
	if (sd->seq_rewritten) {
		spid_data_restore_triplet(seq);
		return;
	}
#endif
	if (sd->spid == 0)
		spid_data_del(sd);
}

/*
 * Delete an element involved to the spid number from SPID<->SLID list
 */
static int
spid_data_del_by_spid(int32_t spid)
{
	struct spid_data *sd = NULL;

	if (spid_data_srch_by_spid(spid, &sd)<0) {
		SPMD_PLOG(SPMD_L_DEBUG, "Can't find spid_data (by spid)");
		return 0;
	}

	if (spid_data_del(sd)<0) {
		SPMD_PLOG(SPMD_L_INTERR, "Can't find spid_data (by spid)");
		return -1;
	}

	return 0;
}

/*
 * Delete elements involved to slid from SPID<->SLID list
 */
int
spmd_spd_delete_by_slid(const char *slid)
{
	struct spid_data *sd = NULL, *sd_next = NULL;
	size_t slen, dlen;
	int ret = 0;

	if (slid == NULL) {
		return -1;
	}
	slen = strlen(slid);

	if (sd_top==NULL) {
		SPMD_PLOG(SPMD_L_DEBUG, "No Security Policy related to %s", slid);
		return 0;
	}

	sd = sd_top;
	do {
		/* after calling spmd_spd_delete(urgent=1), sd will be free'd.
		 * so we have to store sd->next.*/
		sd_next = sd->next;
		dlen = strlen(sd->slid);
		if ( (slen == dlen) && (!strncmp(sd->slid, slid, slen))
				    && (spmd_spd_delete(sd->spid, 0)<0) ) {
			SPMD_PLOG(SPMD_L_INTERR, "Can't delete IPsec Security Policy: spid=%u", sd->spid);
			ret = -1;
		}
		sd = sd_next;
	} while (sd);

	return ret;
}

/*
 * Delete elements involved to slid from SPID<->SLID list
 */
int
spmd_spd_match_delete_by_slid(const char *slid, rc_type samode,
			      struct addrinfo *sres, struct addrinfo *dres,
			      int src_plen, int dst_plen,
			      struct addrinfo *sa_sres, struct addrinfo *sa_dres)
{
	struct spid_data *sd = NULL, *sd_next = NULL;
	size_t slen, dlen;
	int ret = 0;

	if (slid == NULL) {
		return -1;
	}
	slen = strlen(slid);

	if (sd_top==NULL) {
		SPMD_PLOG(SPMD_L_DEBUG, "No Security Policy related to %s", slid);
		return 0;
	}

	sd = sd_top;
	do {
		/* after calling spmd_spd_delete(urgent=1), sd will be free'd.
		 * so we have to store sd->next.*/
		sd_next = sd->next;
		dlen = strlen(sd->slid);
		if ( (slen == dlen) && (!strncmp(sd->slid, slid, slen))
				    && (spmd_spd_match_delete(sd->spid, samode,
					sres, dres, src_plen, dst_plen,
					sa_sres, sa_dres, 0)<0) ) {
			SPMD_PLOG(SPMD_L_INTERR, "Can't delete IPsec Security Policy: spid=%u", sd->spid);
			ret = -1;
		}
		sd = sd_next;
	} while (sd);

	return ret;
}

#ifdef SPMD_DEBUG
/*
 * Show SPID<->SLID elements
 */
static int
spid_data_dump(void)
{
	struct spid_data *sd = NULL;

	if (sd_top == NULL) {
		SPMD_PLOG(SPMD_L_DEBUG, "spid data: no spid<->selector_index");
		return 0;
	}

	SPMD_PLOG(SPMD_L_DEBUG, "spid data: dumping spid<->selector_index entries...");
	for (sd = sd_top; sd; sd = sd->next) {
		SPMD_PLOG(SPMD_L_DEBUG, "{spid=%u, selector_index=%s}", sd->spid, sd->slid);
	}
	SPMD_PLOG(SPMD_L_DEBUG, "spid data: done");

	return 0;
}
#endif

/* pass spmd_data list tree */
const struct spid_data *
spid_data_top(void)
{
	return sd_top;
}


/************************************************************************
 * Handle SPD entries from other apps (e.g. mobile ipv6)
 * Based on:
 *  -> the policy in the configuration must have flag: install off;
 *  -> the selector reqid must match sadb message reqid (!= 0).
 * This is called on SPDADD messages (what about SPDUPDATE ?)
 ************************************************************************/
static int spmd_handle_external(struct rcpfk_msg *rc)
{
	struct rcf_selector *sl_head = NULL;
	struct rcf_selector *sl = NULL;

	/* We should have the reqid of the policy we are adding in rc. */
	if (rc->reqid == 0)
	{
		SPMD_PLOG(SPMD_L_DEBUG, "spmd_handle_external: reqid=0, skipping.");
		return -1;
	}

	/* Ok now we need to find in the configuration if we have a selector that was not installed and with matching reqid. */
	if (rcf_get_selectorlist(&sl_head) < 0) {
		SPMD_PLOG(SPMD_L_INTERR,
			"Can't get Selector list in your configuration file");
		return -1;
	}

	for (sl = sl_head;sl;sl=sl->next) {

		/* Ignore selectors without policies */
		if (!sl->pl)
			continue;
		/* Ignore selectors with installed policies */
		if (sl->pl->install == RCT_BOOL_ON)
			continue;

		/* Try and match the reqid */
		if ((unsigned int)sl->reqid != rc->reqid)
			continue;

		/* We have found a selector */
		SPMD_PLOG(SPMD_L_DEBUG, "Found selector(=%.*s) suitable for the external policy.",
			  (int)sl->sl_index->l, sl->sl_index->s);

		if (spid_data_add_complete(rc->slid /* this is the spid */, rc_vmem2str(sl->sl_index)) < 0)
		{
			SPMD_PLOG(SPMD_L_INTERR, "Failed to create spid_data entry...");
			return -1;
		}

#ifdef SPMD_DEBUG
		spid_data_dump();
#endif /* SPMD_DEBUG */

		return 0;
	}

	/* Not found suitable selector */
	return -1;
}
