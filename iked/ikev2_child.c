/* $Id: ikev2_child.c,v 1.108 2008/09/10 08:30:58 fukumoto Exp $ */

/*
 * Copyright (C) 2004-2005 WIDE Project.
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

#include <config.h>

#include <assert.h>
#include <sys/types.h>
#if TIME_WITH_SYS_TIME
#  include <sys/time.h>
#  include <time.h>
#else
#  if HAVE_SYS_TIME_H
#    include <sys/time.h>
#  else
#    include <time.h>
#  endif
#endif
#include <sys/errno.h>
#include <time.h>
#include <netinet/in.h>

#ifdef HAVE_INTTYPES_H
#  include <inttypes.h>
#endif

#include "racoon.h"

#include "isakmp.h"
#include "dhgroup.h"
#include "oakley.h"
#include "ikev2.h"
#include "isakmp_impl.h"
#include "ikev2_impl.h"
#include "ikev2_rekey_backoff.h"
#include "ikev2_notify.h"
#include "ike_conf.h"
#include "crypto_impl.h"

#include "sockmisc.h"
#include "debug.h"
#include "rc_net.h"
#include "ikev2_tcp_route.h"
#include "ikev2_tcp_stream.h"
#include "ike_pfkey.h"

static int ikev2_update_response(struct sadb_request *,
				 struct sockaddr *, struct sockaddr *,
				 unsigned int, unsigned int, uint32_t);
static void ikev2_child_getspi_done(struct ikev2_child_sa *);
static void ikev2_create_child_responder_cont(struct ikev2_child_sa *);

static int ikev2_add_ipsec_sa(struct ikev2_child_sa *,
			      struct ikev2_child_param *, struct prop_pair *,
			      struct prop_pair *);
static void ikev2_child_expire_callback(void *);
static void ikev2_child_start_lifetime_timer(struct ikev2_child_sa *);
static void ikev2_child_maybe_initial_ke(struct ikev2_child_sa *);
void ikev2_child_arm_expire(struct ikev2_child_sa *, time_t);
static void ikev2_expire_child(struct ikev2_child_sa *);
static void ikev2_expire_sa(struct ikev2_child_sa *child_sa,
			    int expire_mode, rc_type satype, uint32_t spi);

static rc_vchar_t *compute_keymat(struct ikev2_sa *, rc_vchar_t *, size_t,
				  rc_vchar_t *, rc_vchar_t *,
				  rc_vchar_t *addke_sk);

static int ikev2_child_addke_mark(struct ikev2_child_sa *);
static int
peer_proposal_has_dh_group(struct prop_pair *proposal, unsigned int group_id)
{
	struct prop_pair *transf;
	struct prop_pair *t;
	struct ikev2transform *trns;

	for (transf = proposal->tnext; transf; transf = transf->next) {
		for (t = transf; t; t = t->tnext) {
			trns = (struct ikev2transform *)t->trns;
			if (trns && trns->transform_type == IKEV2TRANSFORM_TYPE_DH &&
			    get_uint16(&trns->transform_id) == group_id)
				return 1;
		}
	}
	return 0;
}

struct isakmp_domain ikev2_createchild_doi = {
	ikev2_check_spi_size,	/* check_spi_size */
	sizeof(isakmp_cookie_t),	/* ike_spi_size */
	FALSE,			/* check_reserved_fields */
	FALSE,			/* transform_number */
	ikev2_get_transforms,	/* get_transforms */
	ikev2_compare_transforms,
	ikev2_match_transforms
};

struct child_dispatch {
	void (*enter_state)(struct ikev2_child_sa *);
	enum ikev2_child_state next_state;
	void (*error)(struct ikev2_child_sa *, int);
};

static struct child_dispatch ikev2_child_dispatch[2][IKEV2_CHILD_STATE_NUM] = {
	{			/* initiator */
	 {0, IKEV2_CHILD_STATE_GETSPI, 0},
	 {0, IKEV2_CHILD_STATE_GETSPI_DONE, 0},
	 {ikev2_child_getspi_done, IKEV2_CHILD_STATE_WAIT_RESPONSE, 0},
	 {0, IKEV2_CHILD_STATE_MATURE, 0},
	 {0, IKEV2_CHILD_STATE_MATURE, 0},
	 {0, IKEV2_CHILD_STATE_EXPIRED, 0},
	 {0, IKEV2_CHILD_STATE_REQUEST_SENT, 0},
	 {0, IKEV2_CHILD_STATE_INVALID, 0},
	 },
	{			/* responder */
	 {0, IKEV2_CHILD_STATE_GETSPI, 0},
	 {0, IKEV2_CHILD_STATE_MATURE, 0},
	 {0, IKEV2_CHILD_STATE_INVALID, 0},
	 {0, IKEV2_CHILD_STATE_INVALID, 0},
	 {ikev2_create_child_responder_cont, IKEV2_CHILD_STATE_MATURE, 0},
	 {0, IKEV2_CHILD_STATE_EXPIRED, 0},
	 {0, IKEV2_CHILD_STATE_INVALID, 0},
	 {0, IKEV2_CHILD_STATE_INVALID, 0},
	 }
};

struct sadb_response_method ikev2_sadb_callback = {
	ikev2_child_getspi_response,
	ikev2_update_response,
	ikev2_expired,
	NULL,
};


/*
 * A policy whose SPD rows cannot be installed statically by spmd and are
 * instead posted by iked per child SA (spmif POLICY ADD/DELETE) with the
 * negotiated endpoints: peers_sa_ipaddr IP_RW, or
 * an UNPINNED tunnel (no my_sa_ipaddr and/or peers_sa_ipaddr), whose
 * endpoints follow the IKE_SA — e.g. to a sibling after an RFC 5685
 * redirect.  spmd skips such a policy at startup.
 */
static int
ikev2_child_policy_is_dynamic(struct rcf_policy *pol)
{
	if (!pol)
		return 0;
	if (pol->peers_sa_ipaddr && rcs_is_addr_wildcard(pol->peers_sa_ipaddr))
		return 1;
	return ike_ipsec_mode(pol) == RCT_IPSM_TUNNEL &&
	    (!pol->peers_sa_ipaddr || !pol->my_sa_ipaddr);
}

void
ikev2_child_state_set(struct ikev2_child_sa *child_sa,
		      enum ikev2_child_state state)
{
	enum ikev2_child_state	old_state;
	struct child_dispatch *state_info;

	TRACE((PLOGLOC, "child_sa %p state %s -> %s\n",
	       child_sa,
	       ikev2_child_state_str(child_sa->state),
	       ikev2_child_state_str(state)));

	old_state = child_sa->state;
	child_sa->state = state;
	if (state == IKEV2_CHILD_STATE_EXPIRED) {
		if (child_sa->timer)
			SCHED_KILL(child_sa->timer);
		/*
		 * An initiator child that dies after GETSPI but before
		 * install (IKE_AUTH refused, CREATE_CHILD_SA error or
		 * timeout) holds a reserved inbound SPI: a larval SA on PF_KEY
		 * (FreeBSD/NetBSD), an ALLOCSPI acquire state on XFRM.  Nothing
		 * else deletes it, so it stayed in the SAD until the kernel's
		 * larval timeout (FreeBSD: the wrongpsk row's initiator jail
		 * still had an 'esp mode=tunnel ... state=larval' entry after
		 * the refusal).  Release it now.
		 */
		if (child_sa->is_initiator &&
		    (old_state == IKEV2_CHILD_STATE_GETSPI_DONE ||
		     old_state == IKEV2_CHILD_STATE_WAIT_RESPONSE) &&
		    child_sa->parent && child_sa->selector &&
		    child_sa->selector->pl && child_sa->my_proposal[1]) {
			isakmp_log(child_sa->parent, 0, 0, 0, PLOG_INFO,
			    PLOGLOC, "child aborted in state %s: releasing "
			    "its reserved inbound SPI(s)\n",
			    ikev2_child_state_str(old_state));
			ikev2_child_delete_inbound(child_sa);
		}
	}
	state_info =
		&ikev2_child_dispatch[child_sa->is_initiator ? 0 : 1][state];
	if (state_info->enter_state) {
		state_info->enter_state(child_sa);
		/*
		 * G02: the enter handler moved the child on (e.g. the
		 * responder cont aborted a child whose install failed:
		 * MATURE -> EXPIRED); that nested ikev2_child_state_set
		 * already ran its own transition side effects.  Running the
		 * MATURE ones here would fire SCRIPT_PHASE2_UP and persist a
		 * resume record for a child that was just torn down.
		 */
		if (child_sa->state != state)
			return;
	}

	if (old_state != IKEV2_CHILD_STATE_MATURE &&
	    state == IKEV2_CHILD_STATE_MATURE) {
		/* The initiator of a dynamic (unpinned
		 * tunnel) policy posts its SPD pair once the child is keyed;
		 * the responder does so in its IKE_AUTH/CREATE_CHILD path. */
		if (child_sa->is_initiator && child_sa->preceding_satype == 0 &&
		    LIST_EMPTY(&child_sa->lease_list) && child_sa->selector &&
		    child_sa->parent &&
		    child_sa->selector->pl &&
		    ike_ipsec_mode(child_sa->selector->pl) == RCT_IPSM_TUNNEL &&
		    ikev2_child_policy_is_dynamic(child_sa->selector->pl)) {
			int lifetime;
			struct sockaddr_storage lss, rss;
			struct sockaddr *la, *ra, *nl, *nr;

			/* The SA endpoints, exactly as the SAD install picks
			 * them (the initiator child's own local/remote can
			 * predate an RFC 5685 redirect or be unset), and
			 * remember them for the POLICY DELETE at teardown. */
			la = ike_determine_sa_endpoint(&lss,
			    child_sa->selector->pl->my_sa_ipaddr,
			    child_sa->parent->local);
			ra = ike_determine_sa_endpoint(&rss,
			    child_sa->selector->pl->peers_sa_ipaddr,
			    child_sa->parent->remote);
			nl = la ? rcs_sadup(la) : 0;
			nr = ra ? rcs_sadup(ra) : 0;
			if (nl && nr) {
				if (child_sa->local)
					rc_free(child_sa->local);
				if (child_sa->remote)
					rc_free(child_sa->remote);
				child_sa->local = nl;
				child_sa->remote = nr;
			} else {
				if (nl)
					rc_free(nl);
				if (nr)
					rc_free(nr);
			}
			IPSEC_CONF(lifetime, child_sa->selector->pl->ips,
			    ipsec_sa_lifetime_time, 0);
			if (!(la && ra) ||
			    ike_spmif_post_policy_add(child_sa->selector,
			    RCT_IPSM_TUNNEL, lifetime, child_sa->local,
			    child_sa->remote, child_sa->parent->rmconf) < 0)
				plog(PLOG_INTERR, PLOGLOC, 0,
				    "failed to post dynamic tunnel policy "
				    "to spmd\n");
		}
		ikev2_child_script_hook(child_sa,
					(child_sa->preceding_satype != 0 ?
					 SCRIPT_PHASE2_REKEY :
					 SCRIPT_PHASE2_UP));
		if (child_sa->parent)
			ikev2_resume_save(child_sa->parent);
	} else if (old_state == IKEV2_CHILD_STATE_MATURE &&
		   state != IKEV2_CHILD_STATE_MATURE) {
		if (!child_sa->rekey_inprogress)
			ikev2_child_script_hook(child_sa, SCRIPT_PHASE2_DOWN);
	}
}

void
ikev2_child_state_next(struct ikev2_child_sa *child_sa)
{
	enum ikev2_child_state next_state;
	struct child_dispatch *state_info;

	assert(child_sa->state < IKEV2_CHILD_STATE_NUM);

	state_info =
		&ikev2_child_dispatch[child_sa->is_initiator ? 0 : 1][child_sa->state];
	next_state = state_info->next_state;

	if (next_state == IKEV2_CHILD_STATE_INVALID) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "no next state for %s state %d\n",
		     (child_sa->is_initiator ? "initiator" : "responder"),
		     child_sa->state);
		next_state = IKEV2_CHILD_STATE_EXPIRED;	/* ??? */
	}

	ikev2_child_state_set(child_sa, next_state);
}

void
ikev2_child_param_init(struct ikev2_child_param *p)
{
	p->use_transport_mode = FALSE;
	p->esp_tfc_padding_not_supported = FALSE;
	p->additional_ts_possible = FALSE;
	p->single_pair_required = FALSE;
	p->ts_i = 0;
	p->ts_r = 0;
	p->cfg_payload = 0;
	p->cfg_application_version = 0;
	p->cfg_ip4_dns = 0;
	p->cfg_ip6_dns = 0;
	p->cfg_ip4_nbns = 0;
	p->cfg_ip4_dhcp = 0;
	p->cfg_ip6_dhcp = 0;
	p->cfg_supported_attributes = 0;
	p->cfg_ip4_subnet = 0;
	p->cfg_dns_domain = 0;
	p->cfg_dnssec_ta = 0;
	p->cfg_ip6_subnet = 0;
}

void
ikev2_child_param_destroy(struct ikev2_child_param *p)
{
	if (p->cfg_payload)
		rc_vfree(p->cfg_payload);
	if (p->ts_i)
		rc_vfree(p->ts_i);
	if (p->ts_r)
		rc_vfree(p->ts_r);
}

struct ikev2_child_sa *
ikev2_create_child_sa(struct ikev2_sa *ike_sa, int not_informational)
{
	struct ikev2_child_sa *child_sa;
	static unsigned int child_id;

	if (not_informational)
		ikev2_sa_stop_grace_timer(ike_sa);

	child_sa = racoon_calloc(1, sizeof(struct ikev2_child_sa));
	child_sa->child_id = child_id++;
	LIST_INIT(&child_sa->lease_list);
	LIST_INIT(&child_sa->loan_list);
	LIST_INIT(&child_sa->internal_ip4_addr);
	LIST_INIT(&child_sa->internal_ip4_dns);
	LIST_INIT(&child_sa->internal_ip4_nbns);
	LIST_INIT(&child_sa->internal_ip4_dhcp);
	LIST_INIT(&child_sa->internal_ip4_subnet);
	LIST_INIT(&child_sa->internal_ip6_addr);
	LIST_INIT(&child_sa->internal_ip6_dns);
	LIST_INIT(&child_sa->internal_ip6_dhcp);
	LIST_INIT(&child_sa->internal_ip6_subnet);

	ikev2_insert_child(ike_sa, child_sa);
	++ike_sa->child_created;

	return child_sa;
}

void
ikev2_destroy_child_sa(struct ikev2_child_sa *sa)
{

	/* ikev2_remove_child() must be called before this */
	if (!sa->rekey_inprogress) {
		struct rcf_selector	*selector = 0, *rvrs_selector = 0;
		struct rcf_policy	*policy;

		selector = sa->selector;
		if (selector && rcf_get_rvrs_selector(selector, &rvrs_selector)<0) {
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "failed to get reverse selector\n");
		}
		policy = 0;
		if (selector)
			policy = selector->pl;
		if (rvrs_selector)
			rvrs_selector->next = 0;
		if (selector && selector->next && rvrs_selector) {
			if (rcf_get_rvrs_selector(selector->next, &(rvrs_selector->next))<0) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed to get reverse selector\n");
			}
		}

		if (!LIST_EMPTY(&sa->lease_list)) {
			struct rcf_address	*a;
			struct sockaddr_storage	ss;
			int prefixlen;
			struct rc_addrlist ra;

			/* lease list can have 2 addresses, one AF_INET, one AF_INET6 */
			for (a = LIST_FIRST(&sa->lease_list);
			     a != 0;
			     a = LIST_NEXT(a, link_sa)) {
				ikev2_cfg_addr2sockaddr((struct sockaddr *)&ss, a,
							&prefixlen);
				ra.next = NULL;
				ra.type = RCT_ADDR_INET;
				ra.port = 0;
				ra.prefixlen = prefixlen;
				ra.a.ipaddr = (struct sockaddr *)&ss;
				if (selector && selector->src && selector->src->a.ipaddr &&
				    ra.a.ipaddr->sa_family == selector->src->a.ipaddr->sa_family) {
					if (spmif_post_policy_delete(ike_spmif_socket(),
								     NULL, NULL,
								     selector->sl_index,
								     ike_ipsec_mode(policy),
								     selector->src,
								     &ra,
								     sa->local,
								     sa->remote)) {
						isakmp_log(0, 0, 0, 0,
							   PLOG_INTERR, PLOGLOC,
							   "failed to send delete policy request to spmd\n");
					}
					if (rvrs_selector && spmif_post_policy_delete(ike_spmif_socket(),
								     NULL, NULL,
								     rvrs_selector->sl_index,
								     ike_ipsec_mode(policy),
								     &ra,
								     rvrs_selector->dst,
								     sa->remote,
								     sa->local)) {
						isakmp_log(0, 0, 0, 0,
							   PLOG_INTERR, PLOGLOC,
							   "failed to send delete policy request to spmd\n");
					}
				}
				if (selector && selector->next &&
				   (ra.a.ipaddr->sa_family == selector->next->src->a.ipaddr->sa_family)) {
					if (spmif_post_policy_delete(ike_spmif_socket(),
								     NULL, NULL,
								     selector->next->sl_index,
								     ike_ipsec_mode(policy),
								     selector->next->src,
								     &ra,
								     sa->local,
								     sa->remote)) {
						isakmp_log(0, 0, 0, 0,
							   PLOG_INTERR, PLOGLOC,
							   "failed to send delete policy request to spmd\n");
					}
					if (rvrs_selector && rvrs_selector->next &&
					    spmif_post_policy_delete(ike_spmif_socket(),
								     NULL, NULL,
								     rvrs_selector->next->sl_index,
								     ike_ipsec_mode(policy),
								     &ra,
								     rvrs_selector->next->dst,
								     sa->remote,
								     sa->local)) {
						isakmp_log(0, 0, 0, 0,
							   PLOG_INTERR, PLOGLOC,
							   "failed to send delete policy request to spmd\n");
					}
				}
			}
		} else if (ikev2_child_policy_is_dynamic(policy)) {
			if (selector && spmif_post_policy_delete(ike_spmif_socket(),
						     NULL, NULL,
						     selector->sl_index,
						     ike_ipsec_mode(policy),
						     selector->src,
						     selector->dst,
						     sa->local,
						     sa->remote)) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed to send delete policy request to spmd\n");
			}
			if (rvrs_selector && spmif_post_policy_delete(ike_spmif_socket(),
						     NULL, NULL,
						     rvrs_selector->sl_index,
						     ike_ipsec_mode(policy),
						     rvrs_selector->src,
						     rvrs_selector->dst,
						     sa->remote,
						     sa->local)) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed to send delete policy request to spmd\n");
			}
			if (selector && selector->next && spmif_post_policy_delete(ike_spmif_socket(),
							     NULL, NULL,
							     selector->next->sl_index,
							     ike_ipsec_mode(policy),
							     selector->next->src,
							     selector->next->dst,
							     sa->local,
							     sa->remote)) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed to send delete policy request to spmd\n");
			}
			if (rvrs_selector && rvrs_selector->next && spmif_post_policy_delete(ike_spmif_socket(),
						     NULL, NULL,
						     rvrs_selector->next->sl_index,
						     ike_ipsec_mode(policy),
						     rvrs_selector->next->src,
						     rvrs_selector->next->dst,
						     sa->remote,
						     sa->local)) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed to send delete policy request to spmd\n");
			}
		}
		if (rvrs_selector && rvrs_selector->next)
			rcf_free_selector(rvrs_selector->next);
		if (rvrs_selector)
			rcf_free_selector(rvrs_selector);
	}
	sadb_request_finish(&sa->sadb_request);
	rc_addrpool_release_all(&sa->lease_list);
	if (sa->local)
		rc_free(sa->local);
	if (sa->remote)
		rc_free(sa->remote);
	if (sa->install_in_src)
		rc_free(sa->install_in_src);
	if (sa->install_in_dst)
		rc_free(sa->install_in_dst);
	if (sa->install_out_src)
		rc_free(sa->install_out_src);
	if (sa->install_out_dst)
		rc_free(sa->install_out_dst);
	if (sa->dhpriv)
		rc_vfreez(sa->dhpriv);
	if (sa->dhpub)
		rc_vfree(sa->dhpub);
	if (sa->g_ir)
		rc_vfreez(sa->g_ir);
	if (sa->n_i)
		rc_vfree(sa->n_i);
	if (sa->n_r)
		rc_vfree(sa->n_r);
	if (sa->ts_i)
		rc_vfree(sa->ts_i);
	if (sa->ts_r)
		rc_vfree(sa->ts_r);
	/*
	 * RFC 9370 ADDKE state: the shared secret is key material and
	 * the initiator holds an ML-KEM private key -- zeroize both.
	 * addke_sk is the accumulated SK(1)..SK(n) concat; the link
	 * blob is opaque but still must not linger in the heap.
	 */
	if (sa->addke_sk)
		rc_vfreez(sa->addke_sk);
	if (sa->addke_link)
		rc_vfreez(sa->addke_link);
#ifdef WITH_ADDKE
	/* ML-KEM keypair or classical-DH round state (RFC 9370 rounds may
	 * be a DH group); the helper NULLs every field it frees */
	ikev2_addke_round_state_clear(sa);
#endif
	/*
	 * Informational-exchange child_sa (DPD / DELETE echo) has
	 * selector==NULL.  offsetof(rcf_selector, next)==0x40, so
	 * selector->next here is the 17:47:04 / 18:20:34 SEGV at 0x40
	 * after a completed initiated rekey: 601ebc8's old-child DELETE
	 * expires that dummy, then ikev2_sa_periodic_task (3s) destroys
	 * it.  Guard both the twin and the primary.
	 */
	if (sa->selector && sa->selector->next)
		rcf_free_selector(sa->selector->next);
	if (sa->selector)
		rcf_free_selector(sa->selector);
	if (sa->my_proposal)
		proplist_discard(sa->my_proposal);
	if (sa->peer_proposal)
		proppair_discard(sa->peer_proposal);
	ikev2_child_param_destroy(&sa->child_param);

	if (sa->timer)
		SCHED_KILL(sa->timer);

#define RELEASE_LIST(l)	\
	while (!LIST_EMPTY(&sa->l)) rc_addrpool_release_addr(LIST_FIRST(&sa->l));

	RELEASE_LIST(internal_ip4_addr);
	RELEASE_LIST(internal_ip4_dns);
	RELEASE_LIST(internal_ip4_nbns);
	RELEASE_LIST(internal_ip4_dhcp);
	RELEASE_LIST(internal_ip4_subnet);
	RELEASE_LIST(internal_ip6_addr);
	RELEASE_LIST(internal_ip6_dns);
	RELEASE_LIST(internal_ip6_dhcp);
	RELEASE_LIST(internal_ip6_subnet);

#undef RELEASE_LIST

	if (sa->peer_application_version)
		rc_vfree(sa->peer_application_version);
	if (sa->internal_dns_domain)
		rc_vfree(sa->internal_dns_domain);
	if (sa->internal_dnssec_ta)
		rc_vfree(sa->internal_dnssec_ta);

	racoon_free(sa);
}

struct ikev2_child_sa *
ikev2_create_child_initiator(struct ikev2_sa *ike_sa)
{
	struct ikev2_child_sa *child_sa;

	child_sa = ikev2_create_child_sa(ike_sa, TRUE);
	if (!child_sa)
		return 0;

	child_sa->is_initiator = TRUE;

	return child_sa;
}



/*
 * async DH for the responder PFS path (oakley_dh_gencmp_submit).
 */
struct ikev2_child_responder_ctx {
	struct ikev2_sa *ike_sa;
	struct ikev2_child_sa *child_sa;
	int serial;	/* ike_sa->serial_number, for liveness check */
	const struct dhgroup *dh;	/* group used for gencmp */
	rc_vchar_t *g_i;	/* rc_vdup'd, owned */
	rc_vchar_t *n_i;	/* rc_vdup'd, owned */
	rc_vchar_t *dhpriv;	/* written by gencmp */
	struct rcf_selector *sel4, *sel6;
	struct prop_pair **my_proposal;
	struct prop_pair **parsed_sa;
	struct prop_pair *matching_my_proposal;
	struct prop_pair *matching_peer_proposal;
	struct ikev2_child_sa *old_child_sa;
};

static void
ikev2_child_responder_ctx_free(struct ikev2_child_responder_ctx *ctx)
{
	if (ctx == NULL)
		return;
	if (ctx->g_i)
		rc_vfreez(ctx->g_i);
	if (ctx->n_i)
		rc_vfreez(ctx->n_i);
	if (ctx->dhpriv)
		rc_vfreez(ctx->dhpriv);
	if (ctx->my_proposal)
		proplist_discard(ctx->my_proposal);
	if (ctx->parsed_sa)
		proplist_discard(ctx->parsed_sa);
	if (ctx->matching_my_proposal)
		proppair_discard(ctx->matching_my_proposal);
	if (ctx->matching_peer_proposal)
		proppair_discard(ctx->matching_peer_proposal);
	rc_free(ctx);
}

/* runs on the IKE thread after the worker finished generate+compute */
static void
ikev2_child_responder_after_dh(struct ikev2_child_responder_ctx *ctx)
{
	struct ikev2_sa *ike_sa = ctx->ike_sa;
	struct ikev2_child_sa *child_sa = ctx->child_sa;
	struct rcf_selector *sel4 = ctx->sel4, *sel6 = ctx->sel6;
	struct rcf_policy *pol = child_sa->selector->pl;
	size_t nonce_size;
	int lifetime;

	if (ctx->n_i) {
		child_sa->n_i = ctx->n_i;	/* ownership moves */
		ctx->n_i = NULL;
		nonce_size = ikev2_nonce_size(ike_sa->rmconf);
		child_sa->n_r = random_bytes(nonce_size);
		if (!child_sa->n_r)
			goto fail;
	}

	/*
	 * DH keypair-consistency check: the crypto worker computed
	 * child_sa->g_ir = KEi ^ dhpriv and child_sa->dhpub from the
	 * same keypair.  Re-derive here on the IKE thread and compare
	 * byte-for-byte, so a stale/mismatched private key in the
	 * async handoff (which would silently diverge KEYMAT from the
	 * peer -- observed on iOS rekeys) is caught in the daemon.
	 */
	if (ctx->dh && ctx->dhpriv && child_sa->dhpub && child_sa->g_ir) {
		rc_vchar_t *re = NULL;
		if (oakley_dh_compute(ctx->dh, child_sa->dhpub,
		    ctx->dhpriv, ctx->g_i, &re) == 0 && re) {
			int match = (re->l == child_sa->g_ir->l &&
			    memcmp(re->v, child_sa->g_ir->v, re->l) == 0);
			if (!match)
				isakmp_log(ike_sa, 0, 0, 0, PLOG_INTERR,
				    PLOGLOC,
				    "CHILD_RESP DH recheck MISMATCH "
				    "(worker g_ir vs recompute differ; "
				    "keypair handoff broken)\n");
			rc_vfreez(re);
		} else {
			isakmp_log(ike_sa, 0, 0, 0, PLOG_INTERR, PLOGLOC,
			    "CHILD_RESP DH recheck: recompute failed\n");
		}
	}

	/* save my proposal list to keep SPI values */
	child_sa->my_proposal = proplist_new();
	if (!child_sa->my_proposal)
		goto fail;
	child_sa->my_proposal[1] = ctx->matching_my_proposal;
	ctx->matching_my_proposal = NULL;

	child_sa->peer_proposal = ctx->matching_peer_proposal;
	ctx->matching_peer_proposal = NULL;

	/* RFC 9370: if the matched peer proposal carries ADDKE, arm the
	 * pending state + link so the CREATE_CHILD_SA response includes
	 * the ADDITIONAL_KEY_EXCHANGE notification (16441) and the
	 * subsequent IKE_FOLLOWUP_KE is associated with this child. */
#ifdef WITH_ADDKE
	if (ikev2_child_addke_mark(child_sa) < 0)
		goto fail;
#endif

	/* XXX generate policy */
	if (!LIST_EMPTY(&child_sa->lease_list)) {
		struct rcf_address *a;
		struct sockaddr_storage ss;
		int prefixlen;
		struct rc_addrlist ra;

		IPSEC_CONF(lifetime, pol->ips, ipsec_sa_lifetime_time, 0);
		for (a = LIST_FIRST(&child_sa->lease_list); a != 0;
		     a = LIST_NEXT(a, link_sa)) {
			ikev2_cfg_addr2sockaddr((struct sockaddr *)&ss, a,
			    &prefixlen);
			ra.next = NULL;
			ra.type = RCT_ADDR_INET;
			ra.port = 0;
			ra.prefixlen = prefixlen;
			ra.a.ipaddr = (struct sockaddr *)&ss;

			switch (ra.a.ipaddr->sa_family) {
			case AF_INET:
				if (spmif_post_policy_add(ike_spmif_socket(),
				    NULL, NULL, sel4->sl_index, lifetime,
				    ike_ipsec_mode(pol), sel4->src, &ra,
				    child_sa->local, child_sa->remote))
					goto fail;
				break;
			case AF_INET6:
				if (spmif_post_policy_add(ike_spmif_socket(),
				    NULL, NULL, sel6->sl_index, lifetime,
				    ike_ipsec_mode(pol), sel6->src, &ra,
				    child_sa->local, child_sa->remote))
					goto fail;
				break;
			}
		}
	} else if (!ctx->old_child_sa &&
		   ikev2_child_policy_is_dynamic(pol)) {
		IPSEC_CONF(lifetime, pol->ips, ipsec_sa_lifetime_time, 0);
		if (ike_spmif_post_policy_add(child_sa->selector,
		    ike_ipsec_mode(pol), lifetime,
		    child_sa->local, child_sa->remote,
		    ike_sa->rmconf) < 0)
			goto fail;
		if (child_sa->selector->next) {
			if (ike_spmif_post_policy_add(child_sa->selector->next,
			    ike_ipsec_mode(pol), lifetime,
			    child_sa->local, child_sa->remote,
			    ike_sa->rmconf) < 0)
				goto fail;
		}
	}

	sadb_request_initialize(&child_sa->sadb_request,
				debug_pfkey
				? &sadb_debug_method
				: &sadb_responder_request_method,
				&ikev2_sadb_callback,
				sadb_new_seq(),
				child_sa);

	TRACE((PLOGLOC, "calling getspi\n"));
	ikev2_child_getspi(child_sa);
	TRACE((PLOGLOC, "done\n"));
	ikev2_child_responder_ctx_free(ctx);
	return;

fail:
	ikev2_child_state_set(child_sa, IKEV2_CHILD_STATE_EXPIRED);
	ikev2_child_responder_ctx_free(ctx);
}

static void
ikev2_child_responder_dh_done(int rc, void *arg)
{
	struct ikev2_child_responder_ctx *ctx = arg;
	struct ikev2_sa *ike_sa;
	struct ikev2_child_sa *child_sa;

	/*
	 * Validate liveness before touching anything: the worker wrote
	 * child_sa->dhpub/g_ir while ike_sa was pinned (periodic task
	 * skips pending SAs and their children).  Release the pin as
	 * soon as the SA validates; the child may be gone (abort).
	 */
	ike_sa = ikev2_find_sa_by_serial(ctx->serial);
	if (ike_sa == NULL || ike_sa != ctx->ike_sa) {
		ikev2_child_responder_ctx_free(ctx);
		return;
	}
	ike_sa->crypto_pending = 0;
	child_sa = ctx->child_sa;
	if (!ikev2_child_sa_is_member(ike_sa, child_sa)) {
		ikev2_child_responder_ctx_free(ctx);
		return;
	}
	if (ike_sa->state == IKEV2_STATE_DYING ||
	    ike_sa->state == IKEV2_STATE_DEAD ||
	    child_sa->state == IKEV2_CHILD_STATE_EXPIRED) {
		/* IKE or child aborted while DH ran */
		ikev2_child_responder_ctx_free(ctx);
		return;
	}
	if (rc != 0) {
		TRACE((PLOGLOC, "failed dh_generate/compute\n"));
		ikev2_child_state_set(child_sa, IKEV2_CHILD_STATE_EXPIRED);
		ikev2_child_responder_ctx_free(ctx);
		return;
	}
	ikev2_child_responder_after_dh(ctx);
}

/*
 * creates a responder child_sa
 * then issues GETSPI
 */
/*
 * NDcPP FCS_IPSEC_EXT.1.12: effective ENCR key length (bits) of a
 * matched CHILD_SA proposal, resolved from its ENCR transform (the
 * KEY_LENGTH attribute when present, else the algorithm default).
 * Shared with ikev2_conf.c's ikev2_encr_keylen_bits() for the parent.
 */
static int
ikev2_child_encr_keylen_bits(struct prop_pair *proposal)
{
	struct prop_pair *proto;
	int transform_id = 0;

	if (!proposal)
		return 0;
	/* Mirror ikev2_proposal_to_ipsec(): proposals chain on ->next,
	 * transforms of each proposal chain on ->tnext. */
	for (proto = proposal; proto; proto = proto->next) {
		struct prop_pair *t;

		for (t = proto->tnext; t; t = t->next) {
			struct ikev2transform *trns;
			struct isakmp_data *attr;
			size_t attr_bytes;
			unsigned int keylen_attr = 0;

			trns = (struct ikev2transform *)t->trns;
			if (!trns || trns->transform_type != IKEV2TRANSFORM_TYPE_ENCR)
				continue;
			transform_id = get_uint16(&trns->transform_id);
			attr = (struct isakmp_data *)(trns + 1);
			attr_bytes = get_uint16(&trns->transform_length) -
			    sizeof(struct ikev2transform);
			for (; attr_bytes > 0;
			     attr_bytes -= ISAKMP_ATTRIBUTE_TOTALLENGTH(attr),
			     attr = ISAKMP_NEXT_ATTRIB(attr)) {
				/* This walker mirrors ikev2_proposal_to_ipsec
				 * (ike_conf.c:3771), but where the reference asserts
				 * attr_bytes >= sizeof(struct ikev2attrib), this walker
				 * returns 0 on a short/broken attribute run so the
				 * A12 gate fails closed instead of hitting UB. */
				if (attr_bytes < sizeof(struct ikev2attrib))
					return 0;
				if (get_uint16(&attr->type) ==
				    (IKEV2ATTRIB_SHORT | IKEV2ATTRIB_KEY_LENGTH))
					keylen_attr = get_uint16(&attr->lorv);
			}
			if (transform_id == 0)
				return 0;
			return ikev2_encr_keylen_bits(transform_id, keylen_attr);
		}
	}
	return 0;
}

int
ikev2_create_child_responder(struct ikev2_sa *ike_sa,
			     struct sockaddr *local,
			     struct sockaddr *remote,
			     uint32_t request_message_id,
			     struct ikev2_payload_header *sa_payload,
			     struct ikev2_payload_header *proposed_ts_i,
			     struct ikev2_payload_header *proposed_ts_r,
			     struct ikev2_payload_header *cfg,
			     rc_vchar_t *g_i,
			     rc_vchar_t *n_i,
			     struct ikev2_child_param *child_param,
			     int is_createchild,
			     unsigned int peer_grp,
			     struct ikev2_child_sa *old_child_sa)
{
	size_t nonce_size;
	struct prop_pair **parsed_sa = 0;
	struct rcf_selector *sel4, *sel6;
	struct rcf_policy *pol;
	struct prop_pair **my_proposal = 0;
	struct prop_pair *matching_peer_proposal = 0;
	struct prop_pair *matching_my_proposal = 0;
	struct ikev2_child_sa *child_sa = 0;
	rc_vchar_t *dhpriv = 0;
	int lifetime;
	int err = 0;

	TRACE((PLOGLOC,
	       "ikev2_create_child_responder(%p, 0x%08x, %p, %p, %p, %p, %p)\n",
	       ike_sa, request_message_id, sa_payload, proposed_ts_i,
	       proposed_ts_r, n_i, child_param));
	assert(!child_param->ts_i && !child_param->ts_r);	/* these are output parameters */

	parsed_sa = ikev2_parse_sa(&ikev2_createchild_doi, sa_payload);
	if (!parsed_sa)
		goto invalid_sa_syntax;	/* ??? maybe nomem? */
	/* IKE_AUTH / CREATE_CHILD child (and child rekey) responder: a
	 * disallowed deprecated transform -- including a peer-only ADDKE
	 * round or PFS group the matcher would carry -- is not selectable */
	ikev2_proplist_filter_deprecated(ike_sa->rmconf, parsed_sa);

	child_sa = ikev2_create_child_sa(ike_sa, TRUE);
	if (!child_sa)
		goto fail_nomem;
	TRACE((PLOGLOC, "child_sa: %p\n", child_sa));
	child_sa->state = IKEV2_CHILD_STATE_IDLING;
	child_sa->message_id = request_message_id;
	child_sa->child_param = *child_param;

	child_sa->local = rcs_sadup(local);
	child_sa->remote = rcs_sadup(remote);

#ifdef ENABLE_NATT
	/*
	 * RFC 4555 s3.8: once MOBIKE is negotiated, a host that is not
	 * behind a NAT MUST NOT update its own IKE endpoints from the
	 * packet. A peer behind a NAT is different: the floated port
	 * on the packet is the one ESP must use. A CREATE_CHILD still
	 * in flight from the old address would otherwise install the
	 * new Child SA there after UPDATE_SA_ADDRESSES had already
	 * moved this IKE SA.
	 */
	if (ike_sa->mobike_supported && !ike_sa->behind_nat &&
	    !ike_sa->peer_behind_nat &&
	    ike_sa->local && ike_sa->remote) {
		struct sockaddr *cl, *cr;

		cl = rcs_sadup(ike_sa->local);
		cr = rcs_sadup(ike_sa->remote);
		if (cl == NULL || cr == NULL) {
			if (cl)
				rc_free(cl);
			if (cr)
				rc_free(cr);
			goto fail_nomem;
		}
		rc_free(child_sa->local);
		rc_free(child_sa->remote);
		child_sa->local = cl;
		child_sa->remote = cr;
	} else {
		struct sockaddr *nlocal, *nremote;

		nlocal = rcs_sadup(local);
		nremote = rcs_sadup(remote);
		if (nlocal == NULL || nremote == NULL) {
			if (nlocal)
				rc_free(nlocal);
			if (nremote)
				rc_free(nremote);
			goto fail_nomem;
		}
		if (child_sa->parent->local)
			rc_free(child_sa->parent->local);
		if (child_sa->parent->remote)
			rc_free(child_sa->parent->remote);
		child_sa->parent->local = nlocal;
		child_sa->parent->remote = nremote;
	}
#endif

	if (old_child_sa) {
		/* when rekeying, copy old SA's addresses */
		rc_addrpool_move(&child_sa->lease_list, &old_child_sa->lease_list);
		child_sa->srclist = old_child_sa->srclist;
		old_child_sa->srclist = 0;
		child_sa->dstlist = old_child_sa->dstlist;
		old_child_sa->dstlist = 0;
	}

	/* process CONFIG payload */
	if (cfg) {
		if (ikev2_process_config_request(ike_sa, child_sa, cfg,
						 &child_sa->child_param))
			goto internal_address_failure;
	}

	/* choose conf by ts_i and ts_r, use_transport_mode */
	/* and obtain matching ts_i and ts_r in child_param */
	/*
	 * RFC 7296 §2.23.1 (N3): when transport mode was requested and NAT
	 * was detected, substitute BEFORE the first SPD lookup (TSi if the
	 * peer is NATed, TSr if we are).  Keep a copy of the originals and
	 * retry with them only as a tunnel-mode fallback when the
	 * post-NAT lookup misses.  Without this order a wildcard SPD
	 * matches the client's private address and the narrowed TS sent
	 * back still carries IP1 instead of IPN1.
	 */
#ifdef ENABLE_NATT
	{
		rc_vchar_t *saved_ts_i = NULL, *saved_ts_r = NULL;
		int did_subst = 0;
		int subst_won = 0;

		if (child_sa->child_param.use_transport_mode &&
		    (ike_sa->behind_nat || ike_sa->peer_behind_nat)) {
			size_t li = get_payload_length(proposed_ts_i);
			size_t lr = get_payload_length(proposed_ts_r);

			saved_ts_i = rc_vmalloc(li);
			saved_ts_r = rc_vmalloc(lr);
			if (saved_ts_i == NULL || saved_ts_r == NULL) {
				if (saved_ts_i)
					rc_vfree(saved_ts_i);
				if (saved_ts_r)
					rc_vfree(saved_ts_r);
				goto fail_nomem;
			}
			memcpy(saved_ts_i->v, proposed_ts_i, li);
			memcpy(saved_ts_r->v, proposed_ts_r, lr);
			if (ikev2_addr_substitute(child_sa, proposed_ts_i,
						  proposed_ts_r) != 0) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				     "Could not perform address substitution "
				     "on responder's side\n");
				rc_vfree(saved_ts_i);
				rc_vfree(saved_ts_r);
				goto ts_unacceptable;
			}
			did_subst = 1;
		}
		sel4 = ike_conf_find_ikev2sel_by_ts(proposed_ts_i, proposed_ts_r,
						   child_sa, AF_INET,
						   ike_sa->rmconf);
		sel6 = ike_conf_find_ikev2sel_by_ts(proposed_ts_i, proposed_ts_r,
						   child_sa, AF_INET6,
						   ike_sa->rmconf);
		subst_won = (sel4 || sel6) ? 1 : 0;
		if (!sel4 && !sel6 && did_subst) {
			/* tunnel fallback: restore pre-NAT TS and retry */
			memcpy(proposed_ts_i, saved_ts_i->v, saved_ts_i->l);
			memcpy(proposed_ts_r, saved_ts_r->v, saved_ts_r->l);
			plog(PLOG_INFO, PLOGLOC, NULL,
			     "NAT-T transport SPD miss; retrying with "
			     "original TS (tunnel fallback)\n");
			sel4 = ike_conf_find_ikev2sel_by_ts(proposed_ts_i,
							    proposed_ts_r,
							    child_sa, AF_INET,
							    ike_sa->rmconf);
			sel6 = ike_conf_find_ikev2sel_by_ts(proposed_ts_i,
							    proposed_ts_r,
							    child_sa, AF_INET6,
							    ike_sa->rmconf);
		}
		if (saved_ts_i)
			rc_vfree(saved_ts_i);
		if (saved_ts_r)
			rc_vfree(saved_ts_r);
		if (!sel4 && !sel6)
			goto ts_unacceptable;

		/*
		 * N3 (RFC 7296 s2.23.1 + s2.9): when the substituted
		 * (post-NAT) lookup won, the response TS is the selector's
		 * TS (child_param.ts_i/ts_r) narrowed to the substituted
		 * proposal: the single post-NAT addresses, with the
		 * proposal's protocol and ports intersected with the
		 * selector's.  Echoing the selector expansion would hand the
		 * initiator a wildcard range, and rebuilding from the
		 * address alone (proto ANY, ports 0-65535) would answer
		 * wider than proposed, which s2.9 forbids.  Both address
		 * families are narrowed the same way.
		 */
		if (subst_won) {
			struct ikev2_child_param *n3param = &child_sa->child_param;
			rc_vchar_t *n3i = NULL, *n3r = NULL;
			int nm_i = 0, nm_r = 0;

			if (n3param->ts_i)
				n3i = ikev2_ts_narrow_to_proposal(proposed_ts_i,
				    n3param->ts_i, &nm_i);
			if (n3param->ts_r)
				n3r = ikev2_ts_narrow_to_proposal(proposed_ts_r,
				    n3param->ts_r, &nm_r);
			if ((n3param->ts_i && !n3i) || (n3param->ts_r && !n3r)) {
				if (n3i)
					rc_vfree(n3i);
				if (n3r)
					rc_vfree(n3r);
				if (nm_i || nm_r)
					goto fail_nomem;
				isakmp_log(ike_sa, local, remote, 0,
					   PLOG_PROTOERR, PLOGLOC,
					   "N3: selector TS does not intersect "
					   "the substituted proposal\n");
				goto ts_unacceptable;
			}
			if (n3i) {
				rc_vfree(n3param->ts_i);
				n3param->ts_i = n3i;
			}
			if (n3r) {
				rc_vfree(n3param->ts_r);
				n3param->ts_r = n3r;
			}
			TRACE((PLOGLOC,
			    "N3 narrowed response TS to the post-NAT proposal\n"));
		}
	}
#else
	sel4 = ike_conf_find_ikev2sel_by_ts(proposed_ts_i, proposed_ts_r,
					   child_sa, AF_INET,
					   ike_sa->rmconf);
	sel6 = ike_conf_find_ikev2sel_by_ts(proposed_ts_i, proposed_ts_r,
					   child_sa, AF_INET6,
					   ike_sa->rmconf);
	if (!sel4 && !sel6)
		goto ts_unacceptable;
#endif

	if (sel4)
		child_sa->selector = sel4;
	else
		child_sa->selector = sel6;
	if (sel4 && sel6)
		child_sa->selector->next = sel6;

	if (cfg) {
		if (ikev2_create_config_reply(ike_sa, child_sa, &child_sa->child_param))
			goto fail_nomem;
	}

	pol = child_sa->selector->pl;		/* policy */
	assert(pol != 0);

	/* choose SA as a union of  sa_i2, use_transport_mode, conf */

#ifdef notyet
	for each
		NOTIFY payload USE_TRANSPORT_MODE {
		spi = ikev2_notify_data(payl);
		....;
		}
#else
	if (ike_ipsec_mode(pol) != (child_sa->child_param.use_transport_mode
				    ? RCT_IPSM_TRANSPORT : RCT_IPSM_TUNNEL)) {
		TRACE((PLOGLOC, "ipsec_mode mismatch\n"));
		if (ikev2_selector_check(ike_sa->rmconf) == RCT_PCT_EXACT)
			goto ipsec_mode_mismatch;
		TRACE((PLOGLOC, "obeying peer request (%s)\n",
		       child_sa->child_param.use_transport_mode ?
		       "transport" : "tunnel"));
	}
#endif

	/*
	 * Offer DH only when the peer actually sent a KE payload.
	 * With no KEi the exchange is permitted to be PFS-less
	 * (RFC 7296 2.18) and `ikev2_find_match` would otherwise
	 * fail our DH-transform proposal against a KE-less SAi2
	 * (regression vs pre-efaf7a1 no-PFS interop).  The
	 * need_pfs config gate remains in security contexts.
	 */
	my_proposal = ikev2_ipsec_conf_to_proplist(child_sa,
	    (is_createchild && g_i != NULL) ||
	    ikev2_need_pfs(ike_sa->rmconf) == RCT_BOOL_ON);
	if (!my_proposal)
		goto fail_create_proposal;

	/*
	 * RFC 7296 \u00a72.18: the DH group of the KEi payload MUST equal
	 * the DH group of the selected proposal.  Peer stacks (iOS)
	 * send a single KEi (group 19) while the CREATE_CHILD_SA
	 * proposal list contains several DH alternatives; the generic
	 * first-match below would pick whichever proposal pair lines
	 * up first (often a different group) and then get rejected by
	 * the INVALID_KE gate.  Prefer a matching pair whose DH group
	 * equals the KEi group when one exists.
	 */
	if (g_i && peer_grp != 0) {
		struct prop_pair *peer_keigrp[MAXPROPPAIRLEN];
		int p;

		memset(peer_keigrp, 0, sizeof(peer_keigrp));
		for (p = 0; p < MAXPROPPAIRLEN; ++p) {
			if (parsed_sa[p] &&
			    peer_proposal_has_dh_group(parsed_sa[p], peer_grp))
				peer_keigrp[p] = parsed_sa[p];
		}
		matching_peer_proposal =
			ikev2_find_match(my_proposal, peer_keigrp, PEER);
		matching_my_proposal =
			ikev2_find_match(my_proposal, peer_keigrp, MINE);
		if (!matching_peer_proposal || !matching_my_proposal) {
			/* no KEi-group proposal matched; fall back to the
			 * generic match so the INVALID_KE gate below can
			 * answer with the suggested group */
			if (matching_peer_proposal) {
				proppair_discard(matching_peer_proposal);
				matching_peer_proposal = 0;
			}
			if (matching_my_proposal) {
				proppair_discard(matching_my_proposal);
				matching_my_proposal = 0;
			}
			matching_peer_proposal =
				ikev2_find_match(my_proposal, parsed_sa, PEER);
			if (matching_peer_proposal)
				matching_my_proposal =
					ikev2_find_match(my_proposal, parsed_sa, MINE);
		}
	} else {
		matching_peer_proposal =
			ikev2_find_match(my_proposal, parsed_sa, PEER);
		/*
		 * need_pfs and an IKE_AUTH child: the DH transform is only
		 * a hint there (the child has no KE, RFC 7296 s1.2).  A peer
		 * that sends it (iked) matches above and the group is kept
		 * for the rekey; a peer that strips it (charon) must still
		 * match, KE-less, or need_pfs refuses every such IKE_AUTH
		 * child.  The PFS of later rekeys is enforced in
		 * CREATE_CHILD_SA (ikev2_rekey_childsa / this function).
		 */
		if (!matching_peer_proposal && !is_createchild &&
		    ikev2_need_pfs(ike_sa->rmconf) == RCT_BOOL_ON) {
			proplist_discard(my_proposal);
			my_proposal = ikev2_ipsec_conf_to_proplist(child_sa,
			    FALSE);
			if (!my_proposal)
				goto fail_create_proposal;
			matching_peer_proposal =
				ikev2_find_match(my_proposal, parsed_sa, PEER);
		}
		if (!matching_peer_proposal)
			goto no_proposal_chosen;
		/* make duplicate to allocate my SPI */
		matching_my_proposal =
			ikev2_find_match(my_proposal, parsed_sa, MINE);
	}
	if (!matching_peer_proposal || !matching_my_proposal)
		goto no_proposal_chosen;

	/* NDcPP FCS_IPSEC_EXT.1.12: when parent_child_strength is on,
	 * refuse a CHILD_SA whose ENCR strength exceeds the parent
	 * IKE_SA's (fail closed, NO_PROPOSAL_CHOSEN).  OFF = RFC 7296
	 * permissive (a stronger child is legal). */
	if (ikev2_parent_child_strength(ike_sa->rmconf) == RCT_BOOL_ON) {
		int pbits = 0, cbits = 0;
		struct ikev2_isakmpsa *psa = ike_sa->negotiated_sa;

		if (psa && psa->encr != 0)
			pbits = ikev2_encr_keylen_bits(psa->encr, psa->encrklen);
		cbits = ikev2_child_encr_keylen_bits(matching_my_proposal);
		/* Fail closed on unresolvable strength: with the knob on,
		 * a child or parent strength that cannot be resolved must
		 * not silently slip through the gate.  An own-config matched proposal always
		 * resolves, so this only trips on malformed/unknown ENCR. */
		if (pbits == 0 || cbits == 0) {
			isakmp_log(ike_sa, local, remote, 0,
				   PLOG_PROTOERR, PLOGLOC,
				   "cannot resolve encr strength (parent %d, "
				   "child %d bits); refusing "
				   "(parent_child_strength on)\n",
				   pbits, cbits);
			goto no_proposal_chosen;
		}
		if (cbits > pbits) {
			isakmp_log(ike_sa, local, remote, 0,
				   PLOG_PROTOERR, PLOGLOC,
				   "CHILD_SA encr strength %d bits exceeds "
				   "parent IKE_SA strength %d bits; refusing "
				   "(parent_child_strength on)\n",
				   cbits, pbits);
			goto no_proposal_chosen;
		}
	}

	if (g_i) {
		struct algdef *dhdef;
		struct ikev2_child_responder_ctx *ctx;
		rc_vchar_t *gi_copy, *ni_copy;

		/*
		 * Resolve the DH group from the SELECTED proposal pair
		 * only (shared with the initiator, 116bea5).  Never
		 * borrow ike_sa->negotiated_sa->dhdef: that is the
		 * IKE_SA's group, and using it for a proposal whose
		 * transform list carries no DH silently derives g^ir
		 * KEYMAT on our side while the peer (iOS) derives the
		 * PFS-less schedule — first ESP dies, iOS deletes the
		 * IKE_SA.  If no DH transform was selected, the child
		 * is PFS-less per RFC 7296 §2.18.
		 */
		dhdef = ikev2_child_dhdef(matching_my_proposal,
					  matching_peer_proposal);
		if (!dhdef)
			goto no_pfs;

		/*
		 * RFC 7296 §1.3.2/§2.18: the DH group of the KEi payload
		 * MUST be the group of the proposal we select.  Computing
		 * DH across a group mismatch silently diverges KEYMAT
		 * (23:12 drop) — reject instead.
		 */
		if (peer_grp != 0 && dhdef->transform_id != peer_grp) {
			isakmp_log(ike_sa, local, remote, 0,
				   PLOG_PROTOERR, PLOGLOC,
				   "KEi group %u does not match selected proposal DH group %u, responding INVALID_KE_PAYLOAD\n",
				   peer_grp, dhdef->transform_id);
			++isakmpstat.invalid_ke_payload;
			child_param->notify_code = dhdef->transform_id;
			err = IKEV2_INVALID_KE_PAYLOAD;
			goto fail;
		}

		child_sa->dhgrp = dhdef;

		/*
		 * Async gencmp. This function returns now; the tail
		 * (nonce, policy, GETSPI) runs in
		 * ikev2_child_responder_after_dh on the IKE thread.
		 * Copy g_i/n_i — the caller frees them on return.
		 */
		gi_copy = rc_vdup(g_i);
		ni_copy = n_i ? rc_vdup(n_i) : NULL;
		ctx = calloc(1, sizeof(*ctx));
		if (gi_copy == NULL || (n_i && ni_copy == NULL) ||
		    ctx == NULL) {
			if (gi_copy)
				rc_vfreez(gi_copy);
			if (ni_copy)
				rc_vfreez(ni_copy);
			if (ctx)
				rc_free(ctx);
			goto fail_nomem;
		}
		ctx->ike_sa = ike_sa;
		ctx->child_sa = child_sa;
		ctx->g_i = gi_copy;
		ctx->n_i = ni_copy;
		ctx->sel4 = sel4;
		ctx->sel6 = sel6;
		ctx->my_proposal = my_proposal;
		my_proposal = NULL;
		ctx->parsed_sa = parsed_sa;
		parsed_sa = NULL;
		ctx->matching_my_proposal = matching_my_proposal;
		matching_my_proposal = NULL;
		ctx->matching_peer_proposal = matching_peer_proposal;
		matching_peer_proposal = NULL;
		ctx->old_child_sa = old_child_sa;
		ctx->serial = ike_sa->serial_number;

		ike_sa->crypto_pending = 1;
		ctx->dh = (const struct dhgroup *)dhdef->definition;
		if (oakley_dh_gencmp_submit((struct dhgroup *)dhdef->definition,
		    ctx->g_i, &child_sa->dhpub, &ctx->dhpriv,
		    &child_sa->g_ir, ikev2_child_responder_dh_done,
		    ctx) != 0) {
			ike_sa->crypto_pending = 0;
			TRACE((PLOGLOC, "failed dh submit\n"));
			ikev2_child_responder_ctx_free(ctx);
			goto fail_internal;
		}
		return 0;	/* resumed in ikev2_child_responder_dh_done */
	}

      no_pfs:
	/*
	 * AUTH child (RFC 7296 2.17: initial-child keying derives from
	 * SK_d, no child DH exchange happens at IKE_AUTH) -- but when the
	 * negotiated AUTH-child proposal pair carried a DH transform the
	 * group is a real negotiated parameter (the iPhone EnablePFS
	 * shape).  Record it on child_sa->dhgrp so a later
	 * responder-minted rekey mirrors THAT group into its KEi instead
	 * of borrowing the IKE_SA's dhdef.  Only fires when a DH transform
	 * was actually matched on both sides (no-op for the classic rows).
	 */
	if (!is_createchild) {
		struct algdef *adhdef = ikev2_child_dhdef(matching_my_proposal,
						      matching_peer_proposal);
		if (adhdef)
			child_sa->dhgrp = adhdef;
	}

	if (is_createchild &&
	    ikev2_need_pfs(ike_sa->rmconf) == RCT_BOOL_ON) {
		isakmp_log(ike_sa, local, remote, 0, PLOG_INTERR,
			   PLOGLOC, "message lacks KEi payload\n");
		++isakmpstat.malformed_message;
		err = IKEV2_INVALID_SYNTAX;
		goto fail;
	}

	if (n_i) {
		child_sa->n_i = n_i;
		nonce_size = ikev2_nonce_size(ike_sa->rmconf);
		child_sa->n_r = random_bytes(nonce_size);
		if (!child_sa->n_r)
			goto fail_nomem;
	}

	/* save my proposal list to keep SPI values */
	child_sa->my_proposal = proplist_new();
	if (!child_sa->my_proposal)
		goto fail_nomem;
	child_sa->my_proposal[1] = matching_my_proposal;
	matching_my_proposal = 0;

	child_sa->peer_proposal = matching_peer_proposal;
	matching_peer_proposal = 0;

	/* re-offer ADDKE (type-6) in the rekey/response proposal: the
	 * peer's CREATE_CHILD request may a offer it (or addke_unrequested
	 * drives it); the response is packed straight from my_proposal, so
	 * append the type-6 here for ikev2_construct_sa() to carry. */
	ikev2_child_maybe_reoffer_addke(child_sa);

	/* RFC 9370: if the matched peer proposal carries ADDKE, arm the
	 * pending state + link so the CREATE_CHILD_SA response includes
	 * the ADDITIONAL_KEY_EXCHANGE notification (16441) and the
	 * subsequent IKE_FOLLOWUP_KE is associated with this child. */
	if (ikev2_child_addke_mark(child_sa) < 0)
		goto no_proposal_chosen;

	/* XXX generate policy */
	if (!LIST_EMPTY(&child_sa->lease_list)) {
		struct rcf_address	*a;
		struct sockaddr_storage	ss;
		int prefixlen;
		struct rc_addrlist ra;

		/* lease list can have 2 addresses, one AF_INET, one AF_INET6 */

		IPSEC_CONF(lifetime, pol->ips, ipsec_sa_lifetime_time, 0);
		for (a = LIST_FIRST(&child_sa->lease_list); a != 0;
		     a = LIST_NEXT(a, link_sa)) {
			ikev2_cfg_addr2sockaddr((struct sockaddr *)&ss, a,
						&prefixlen);
			ra.next = NULL;
			ra.type = RCT_ADDR_INET;
			ra.port = 0;
			ra.prefixlen = prefixlen;
			ra.a.ipaddr = (struct sockaddr *)&ss;

			switch (ra.a.ipaddr->sa_family) {
			case AF_INET:
				if (spmif_post_policy_add(ike_spmif_socket(), NULL, NULL,
							  sel4->sl_index,
							  lifetime, ike_ipsec_mode(pol),
							  sel4->src,
							  &ra,
							  child_sa->local,
							  child_sa->remote)) {
					goto fail_internal;
				}
				break;
			case AF_INET6:
				if (spmif_post_policy_add(ike_spmif_socket(), NULL, NULL,
							  sel6->sl_index,
							  lifetime, ike_ipsec_mode(pol),
							  sel6->src,
							  &ra,
							  child_sa->local,
							  child_sa->remote)) {
					goto fail_internal;
				}
				break;
			}
		}
	} else if (!old_child_sa &&
		   ikev2_child_policy_is_dynamic(pol)) {
		IPSEC_CONF(lifetime, pol->ips, ipsec_sa_lifetime_time, 0);
		if (ike_spmif_post_policy_add(child_sa->selector,
					      ike_ipsec_mode(pol), lifetime,
					      child_sa->local, child_sa->remote,
					      ike_sa->rmconf) < 0)
			goto fail_internal;
		if (child_sa->selector->next) {
			if (ike_spmif_post_policy_add(child_sa->selector->next,
						      ike_ipsec_mode(pol), lifetime,
						      child_sa->local, child_sa->remote,
						      ike_sa->rmconf) < 0)
				goto fail_internal;
		}
	}

	sadb_request_initialize(&child_sa->sadb_request,
				debug_pfkey
				? &sadb_debug_method
				: &sadb_responder_request_method,
				&ikev2_sadb_callback,
				sadb_new_seq(),
				child_sa);

	TRACE((PLOGLOC, "calling getspi\n"));
	ikev2_child_getspi(child_sa);
	TRACE((PLOGLOC, "done\n"));

	/* ikev2_create_child_responder_cont() is called when
	 * state transits to GETSPI_DONE */

      done:
	if (dhpriv)
		rc_vfreez(dhpriv);
	if (my_proposal)
		proplist_discard(my_proposal);
	if (parsed_sa)
		proplist_discard(parsed_sa);
	return err;

      fail:
	if (child_sa)
		ikev2_child_state_set(child_sa, IKEV2_CHILD_STATE_EXPIRED);
	if (matching_my_proposal)
		proppair_discard(matching_my_proposal);
	if (matching_peer_proposal)
		proppair_discard(matching_peer_proposal);
	child_sa = 0;
	goto done;

      invalid_sa_syntax:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_PROTOERR, PLOGLOC, "invalid SA payload syntax\n");
	++isakmpstat.malformed_payload;
	err = IKEV2_INVALID_SYNTAX;
	goto fail;
      ipsec_mode_mismatch:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_PROTOERR, PLOGLOC,
		   "ipsec mode does not match where exact match specified, returning NO_PROPOSAL_CHOSEN\n");
	++isakmpstat.no_proposal_chosen;
	err = IKEV2_NO_PROPOSAL_CHOSEN;
	goto fail;
      no_proposal_chosen:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_PROTOERR, PLOGLOC, "no proposal chosen\n");
	++isakmpstat.no_proposal_chosen;
	err = IKEV2_NO_PROPOSAL_CHOSEN;
	goto fail;
      fail_create_proposal:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_PROTOERR, PLOGLOC, "failed creating proposal\n");
	++isakmpstat.fail_process_packet;
	err = IKEV2_INVALID_SYNTAX; /* ??? */
	goto fail;
      ts_unacceptable:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_PROTOERR, PLOGLOC, "ts unacceptable\n");
	++isakmpstat.ts_unacceptable;
	err = IKEV2_TS_UNACCEPTABLE;
	goto fail;
      internal_address_failure:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_PROTOERR, PLOGLOC, "address allocation failure\n");
	++isakmpstat.internal_address_failure;
	err = IKEV2_INTERNAL_ADDRESS_FAILURE;
	goto fail;
      fail_nomem:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC, "failed allocating memory\n");
	++isakmpstat.fail_process_packet;
	err = IKEV2_INVALID_SYNTAX; /* ??? */
	goto fail;
      fail_internal:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC, "failed for internal error\n");
	++isakmpstat.fail_process_packet;
	err = IKEV2_INVALID_SYNTAX; /* ??? */
	goto fail;
}

/*
 * RFC 9370 ADDKE negotiation on the matched child proposal.
 * Returns 0 when acceptable, -1 when the remote's downgrade policy
 * (addke_required) forbids a plain (non-ADDKE) match.
 */
static int
ikev2_child_addke_mark(struct ikev2_child_sa *child_sa)
{
	int peer_addke = 0;
	int nrounds = 0;

	/*
	 * The initial IKE_AUTH child is always CLASSICAL.  Marking it
	 * ADDKE-pending (whether from the peer's type-6 offer or from
	 * responder-driven addke_unrequested) leaves the ESP child
	 * uninstalled waiting for a followup that a non-ADDKE-echo peer
	 * never sends, so the ESP never comes up and the peer DELETEs
	 * IKE_SA -- observed live as the iOS default profile failing to
	 * connect (fast fail) then our anti-DoS cookies (slow fail).
	 * ADDKE belongs on CREATE_CHILD (rekey) only, i.e. once the parent
	 * IKE_SA is ESTABLISHED.  An explicit addke_required opt-in keeps
	 * working even on the AUTH child.  (Responder-driven addke_unrequested
	 * is likewise gated to parent ESTABLISHED below.)
	 */
	int auth_child = !(child_sa->parent &&
	    child_sa->parent->state == IKEV2_STATE_ESTABLISHED);
	int addke_forced = child_sa->parent && child_sa->parent->rmconf &&
	    ikev2_addke_required(child_sa->parent->rmconf) == RCT_BOOL_ON;

	/*
	 * Collect every ADDKE transform in the matched proposal, in
	 * wire order.  RFC 9370 s2.2.1: additional key exchanges run in
	 * order of their Transform Type values (ADDKE1=6 first); the
	 * per-round KE method must match the nth negotiated method
	 * (s2.2.4).  Our proposal carries only type 6 today, so a
	 * single round is the common case; the array generalizes it.
	 */
	if (child_sa->peer_proposal != NULL) {
		/* RFC 9370 s2.2.1: NONE choices are not rounds; s2.2.2:
		 * our choice MUST NOT repeat an algorithm.  The generic
		 * matcher selects each ADDKE type independently and does not
		 * search for a distinct combination, so a repeated method is
		 * answered with NO_PROPOSAL_CHOSEN rather than sent. */
		if (ikev2_addke_collect_rounds(child_sa->peer_proposal,
					       child_sa->addke_methods,
					       &nrounds, NULL) < 0) {
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_PROTOERR, PLOGLOC,
				   "ADDKE selection would repeat a key "
				   "exchange method (RFC 9370 s2.2.2); "
				   "refusing child\n");
			child_sa->addke_nrounds = 0;
			return -1;
		}
		peer_addke = (nrounds > 0);
		child_sa->addke_nrounds = nrounds;
		child_sa->addke_round = 0;
		child_sa->addke_peer_offer = (nrounds > 0);
		if (nrounds > 0)
			child_sa->addke_method = child_sa->addke_methods[0];

		/* initial IKE_AUTH child: drop the peer's ADDKE offer too --
		 * it must stay classical (see the auth_child note above). */
		if (auth_child && !addke_forced) {
			peer_addke = 0;
			nrounds = 0;
			child_sa->addke_nrounds = 0;
			child_sa->addke_peer_offer = 0;
			child_sa->addke_method = 0;
			child_sa->addke_round = 0;
		}
	}

	/* required: the peer MUST offer ADDKE, or refuse the child. */
	if (child_sa->parent && child_sa->parent->rmconf &&
	    ikev2_addke_required(child_sa->parent->rmconf) == RCT_BOOL_ON) {
#ifdef WITH_ADDKE
		if (!peer_addke || ikev2_addke_selectable() == 0) {
#else
		if (1) {
#endif
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_PROTOERR, PLOGLOC,
				   "addke_required on but peer proposal "
				   "lacks ADDKE; refusing child\n");
			return -1;
		}
	}

	/* Apple responder-driven ADDKE: the peer initiates a classical-only
	 * CREATE_CHILD but, when our response carries a type-6 (enabled via
	 * the addke_unrequested remote config keyword), it drives the
	 * IKE_FOLLOWUP_KE anyway.
	 * Peer offered no ADDKE transform, so bind the method we offered and
	 * keep the child pending so the followup correlates and completes.
	 */
	if (!peer_addke && child_sa->parent &&
	    child_sa->parent->state == IKEV2_STATE_ESTABLISHED &&
	    child_sa->parent->rmconf &&
	    ikev2_addke_unrequested(child_sa->parent->rmconf) == RCT_BOOL_ON) {
		child_sa->addke_nrounds = 1;
		child_sa->addke_round = 0;
		child_sa->addke_methods[0] = IKEV2TRANSF_ADDKE_MLKEM768;
		child_sa->addke_method = child_sa->addke_methods[0];
		peer_addke = 1;
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_INFO, PLOGLOC,
			   "responder-driven ADDKE: peer offered none; "
			   "offering type-6 %u and holding pending\n",
			   child_sa->addke_method);
	}

	if (peer_addke) {
		child_sa->addke_pending = 1;
		child_sa->addke_link = random_bytes(16);
		TRACE((PLOGLOC, "child_sa %p marked ADDKE pending\n",
		       child_sa));
	}
	return 0;
}

static void ikev2_addke_wait_timeout(void *);

/*
 * Arm (or re-arm) the followup-wait timeout on a pending ADDKE child.
 * Exported: the multi-round followup handler re-arms between rounds.
 */
void
ikev2_child_addke_arm_timeout(struct ikev2_child_sa *child_sa)
{
	if (child_sa->timer)
		SCHED_KILL(child_sa->timer);
	child_sa->timer =
	    sched_new(10, ikev2_addke_wait_timeout, child_sa);
}

/*
 * Complete the deferred install of an ADDKE child once the
 * IKE_FOLLOWUP_KE exchange supplied SK(1): run the shared keymat+XFRM
 * path (ikev2_add_ipsec_sa reads child_sa->addke_sk).  Called from
 * ikev2_followup_ke_recv().  Returns 0 on success, -1 on failure.
 */
/*
 * A deferred (RFC 9370 IKE_FOLLOWUP_KE) install is the point where the
 * child SA becomes usable, exactly like the plain path's
 * ikev2_add_ipsec_sa() + IKEV2_CHILD_STATE_MATURE in
 * ikev2_createchild_initiator_recv.  The initiator's ADDKE child sat in
 * WAIT_RESPONSE forever: ikev2_expired() matches only MATURE children
 * ("child_sa %p state 3 skipped"), so its soft/hard expire found no owner
 * ("SADB_EXPIRE message does not have corresponding request"), the child
 * was never rekeyed again, and the PQC lineage died after one ADDKE
 * generation.  A responder child is already MATURE here (entering MATURE
 * is what ran ikev2_create_child_responder_cont and deferred the install),
 * so only move a child that is not; re-entering MATURE on a responder
 * would re-run that dispatcher.
 */
static void
ikev2_child_addke_mature(struct ikev2_child_sa *child_sa)
{
	if (child_sa->state != IKEV2_CHILD_STATE_MATURE)
		ikev2_child_state_set(child_sa, IKEV2_CHILD_STATE_MATURE);
}

int
ikev2_child_addke_install(struct ikev2_child_sa *child_sa)
{
	if (!child_sa || !child_sa->addke_pending) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "ikev2_child_addke_install: child not ADDKE pending\n");
		return -1;
	}
	if (child_sa->addke_sk == NULL) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "ikev2_child_addke_install: no SK(1)\n");
		return -1;
	}

	if (ikev2_add_ipsec_sa(child_sa, &child_sa->child_param,
			       child_sa->peer_proposal,
			       child_sa->my_proposal[1]) != 0)
		return -1;
	/* The IKE_FOLLOWUP_KE completed: cancel the 10s ADDKE arm-wait timer so
	 * it cannot fire later and abort the just-installed child.  Async-init
	 * completion MUST cancel the async wait — otherwise every successful
	 * init/rekey ADDKE child is torn down at the 10s mark by the stale arm
	 * timer (observed live: install succeeded but 'ADDKE followup timeout'
	 * aborted it on both sides). */
	if (child_sa->timer)
		SCHED_KILL(child_sa->timer);
	child_sa->addke_pending = 0;
	ikev2_child_addke_mature(child_sa);
	ikev2_child_start_lifetime_timer(child_sa);
	return 0;
}

static void
ikev2_addke_wait_timeout(void *param)
{
	struct ikev2_child_sa *child_sa = param;

	/* The child may have completed (followup done, install ran) with a
	 * stale arm timer still pending — never abort a non-pending child. */
	if (!child_sa || !child_sa->addke_pending)
		return;

	/* rfc9370 s2.2.4: if the initiator never starts the
	 * IKE_FOLLOWUP_KE exchanges, the responder MUST delete the
	 * associated state after a reasonable period (5-20s).
	 *
	 * But when WE forced type-6 on a classical peer (addke_unrequested,
	 * responder-driven), a missing followup is expected — the peer never
	 * offered ADDKE and may just ignore the type-6 we injected.  Aborting
	 * would destroy a perfectly good classical SA.  Downgrade: install the
	 * negotiated plain ESP instead of tearing the child down. */
	if (!child_sa->addke_peer_offer) {
		isakmp_log(child_sa->parent, 0, 0, 0, PLOG_INFO, PLOGLOC,
			   "responder-driven ADDKE: no followup from a "
			   "classical initiator; installing plain child %p\n",
			   child_sa);
		if (child_sa->timer)
			SCHED_KILL(child_sa->timer);
		child_sa->addke_pending = 0;
		if (ikev2_add_ipsec_sa(child_sa, &child_sa->child_param,
				       child_sa->peer_proposal,
				       child_sa->my_proposal[1]) != 0) {
			ikev2_child_abort(child_sa, ETIMEDOUT);
			return;
		}
		ikev2_child_addke_mature(child_sa);
		ikev2_child_start_lifetime_timer(child_sa);
		return;
	}

	isakmp_log(child_sa->parent, 0, 0, 0, PLOG_PROTOWARN, PLOGLOC,
		   "ADDKE followup timeout; aborting pending child %p\n",
		   child_sa);
	ikev2_child_abort(child_sa, ETIMEDOUT);
}

/*
 * G02 / RFC 7296 s2.1, s3.10.1: a responder that cannot install the
 * CHILD_SA it negotiated MUST still answer the CREATE_CHILD_SA request;
 * NO_PROPOSAL_CHOSEN is the generic "CHILD_SA could not be created"
 * error (s1.3 "the responder ... MUST reply with an error Notify").
 * Silence left the initiator retransmitting the same request until its
 * IKE SA timed out, tearing down every child, old ones included.  The
 * response is built from the message ID the request carried (stored in
 * child_sa->message_id by ikev2_createchild_responder_recv) and is
 * armed in response_info, so a retransmitted request is answered with
 * the same error instead of being re-processed.
 *
 * Returns 0 if the error response was handed to the transmit path.
 */
int
ikev2_createchild_responder_send_error(struct ikev2_sa *ike_sa,
				       struct ikev2_child_sa *child_sa,
				       int notify_type)
{
	struct ikev2_payloads payl;
	rc_vchar_t *n;
	rc_vchar_t *pkt = 0;
	int status = -1;

	ikev2_payloads_init(&payl);
	n = ikev2_notify_payload(IKEV2_NOTIFY_PROTO_NONE, 0, 0, notify_type,
				 0, 0);
	if (!n)
		goto done;
	ikev2_payloads_push(&payl, IKEV2_PAYLOAD_NOTIFY, n, TRUE);
	pkt = ikev2_packet_construct(IKEV2EXCH_CREATE_CHILD_SA,
				     (ike_sa->is_initiator ?
				      IKEV2FLAG_INITIATOR : 0) |
				     IKEV2FLAG_RESPONSE, child_sa->message_id,
				     ike_sa, &payl);
	if (!pkt)
		goto done;
	if (ikev2_transmit_response(ike_sa, pkt, ike_sa->local,
				    ike_sa->remote) != 0)
		goto done;
	pkt = 0;		/* owned by response_info now */
	status = 0;
      done:
	if (pkt)
		rc_vfree(pkt);
	ikev2_payloads_destroy(&payl);
	if (status != 0) {
		isakmp_log(ike_sa, 0, 0, 0, PLOG_INTERR, PLOGLOC,
			   "failed sending CREATE_CHILD_SA error response "
			   "(notify %d)\n", notify_type);
		++isakmpstat.fail_send_packet;
	}
	return status;
}

/*
 * G02 responder install-failure arm.  CREATE_CHILD_SA (IKE SA
 * ESTABLISHED): answer N(NO_PROPOSAL_CHOSEN), then abort the new child;
 * the old child of a rekey is untouched.  The IKE_AUTH initial child
 * (RES_IKE_AUTH_RCVD) cannot be answered with a child-only error -- an
 * IKE_AUTH response must carry IDr/AUTH (RFC 7296 s2.21.3) -- so that
 * case keeps the pre-existing abort-only behaviour (tracked separately).
 */
void
ikev2_child_responder_install_failed(struct ikev2_child_sa *child_sa,
				     int err)
{
	struct ikev2_sa *ike_sa = child_sa->parent;

	if (ike_sa->state == IKEV2_STATE_ESTABLISHED)
		(void)ikev2_createchild_responder_send_error(ike_sa, child_sa,
						IKEV2_NO_PROPOSAL_CHOSEN);
	else
		isakmp_log(ike_sa, 0, 0, 0, PLOG_INTERR, PLOGLOC,
			   "child %p install failed in IKE SA state %d; "
			   "no CREATE_CHILD_SA error response\n",
			   child_sa, ike_sa->state);
	ikev2_child_abort(child_sa, err);
}

/*
 * ikev2_create_child_responder_cont:
 *     called when child_sa state transits from GETSPI to MATURE
 */
static void
ikev2_create_child_responder_cont(struct ikev2_child_sa *child_sa)
{
	struct ikev2_sa *ike_sa;

	TRACE((PLOGLOC, "ikev2_create_child_responder_cont(%p)\n", child_sa));

	assert(!child_sa->is_initiator);
	assert(child_sa->parent != 0);
	ike_sa = child_sa->parent;

	/*
	 * RFC 9370 ADDKE: the CREATE_CHILD_SA response is sent before
	 * the followup exchange completes — SK(1) is not known yet, so
	 * the keymat+XFRM install is deferred to ikev2_child_addke_install()
	 * (called from ikev2_followup_ke_recv).  In the meantime arm the
	 * followup-wait timeout (rfc9370 s2.2.4: 5-20s).
	 */
	if (child_sa->addke_pending) {
		ikev2_child_addke_arm_timeout(child_sa);
		/*
		 * RFC 9370 ADDKE on the INITIAL IKE_AUTH child must NOT be answered
		 * with a bare CREATE_CHILD_SA response — an IKE_AUTH response MUST
		 * carry IDr and AUTH (RFC 7296 s1.2 #2, s2.15); a child-only reply
		 * makes the initiator abort "message lacks IDr" (the WITH_ADDKE
		 * matrix exposed exactly this).  Only the rekey case
		 * (STATE_ESTABLISHED) is a genuine CREATE_CHILD_SA and sends the
		 * child-only form.  For the initial child answer via
		 * ikev2_responder_state1_send(); the keymat+XFRM install stays
		 * deferred to ikev2_child_addke_install() from the FOLLOWUP_KE.
		 */
		if (ike_sa->state == IKEV2_STATE_RES_IKE_AUTH_RCVD)
			ikev2_responder_state1_send(ike_sa, child_sa);
		else
			ikev2_createchild_responder_send(ike_sa, child_sa);
		return;
	}

	/*
	 * G02: the CHILD-SA install is a transaction.  ikev2_add_ipsec_sa
	 * returns non-zero on a synchronous install failure (keymat alloc,
	 * proposal_to_ipsec).  Ignoring it treated a failed install as
	 * success: the child was marked MATURE (by the state dispatcher
	 * that ran this cont) and a success CREATE_CHILD_SA response went
	 * out for a CHILD_SA that was never installed, deleting the old
	 * child of an in-flight rekey.  On failure answer the request with
	 * an error and abort the child (ikev2_child_responder_install_failed)
	 * -- this preserves the old child / rekey state and removes the
	 * partial new state.
	 */
	{
		int err = ikev2_add_ipsec_sa(child_sa, &child_sa->child_param,
					    child_sa->peer_proposal,
					    child_sa->my_proposal[1]);
		if (err) {
			isakmp_log(ike_sa, 0, 0, 0, PLOG_INTERR, PLOGLOC,
				   "responder failed adding ipsec SA (err %d); "
				   "aborting child %p, old child preserved\n",
				   err, child_sa);
			ikev2_child_responder_install_failed(child_sa, EIO);
			return;
		}
	}

	ikev2_child_start_lifetime_timer(child_sa);

	TRACE((PLOGLOC, "ike_sa state %d\n", ike_sa->state));
	switch (ike_sa->state) {
	case IKEV2_STATE_RES_IKE_AUTH_RCVD:
		ikev2_responder_state1_send(ike_sa, child_sa);
		ikev2_child_maybe_initial_ke(child_sa);
		break;
	case IKEV2_STATE_ESTABLISHED:
		ikev2_createchild_responder_send(ike_sa, child_sa);
		break;
	default:
		/* unexpected */
		isakmp_log(ike_sa, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "unexpected state %d\n", ike_sa->state);
		break;
	}
}

void
ikev2_insert_child(struct ikev2_sa *ike_sa, struct ikev2_child_sa *child_sa)
{
	IKEV2_CHILD_LIST_LINK(&ike_sa->children, child_sa);
	child_sa->parent = ike_sa;
}

void
ikev2_remove_child(struct ikev2_child_sa *child_sa)
{
	IKEV2_CHILD_LIST_REMOVE(&child_sa->parent->children, child_sa);
}

struct ikev2_child_sa *
ikev2_choose_pending_child(struct ikev2_sa *ike_sa, int may_be_informational)
{
	struct ikev2_child_sa *sa;

#ifdef notyet
	/* window */
#else
	if (ike_sa->request_pending > 0)
		return 0;
#endif

	for (sa = IKEV2_CHILD_LIST_FIRST(&ike_sa->children);
	     sa;
	     sa = IKEV2_CHILD_LIST_NEXT(sa)) {
		if (sa->is_initiator
		    && sa->state == IKEV2_CHILD_STATE_GETSPI_DONE)
			return sa;
		if (may_be_informational
		    && sa->is_initiator
		    && sa->state == IKEV2_CHILD_STATE_REQUEST_PENDING)
			return sa;
	}
	return 0;
}

struct ikev2_child_sa *
ikev2_find_child_sa(struct ikev2_sa *ike_sa, int is_responder, uint32_t id)
{
	struct ikev2_child_sa *sa;

	for (sa = IKEV2_CHILD_LIST_FIRST(&ike_sa->children);
	     !IKEV2_CHILD_LIST_END(sa);
	     sa = IKEV2_CHILD_LIST_NEXT(sa)) {
		if (((is_responder && !sa->is_initiator)
		     || (!is_responder && sa->is_initiator))
		    && sa->message_id == id)
			return sa;
	}
	return 0;
}

struct ikev2_child_sa *
ikev2_find_request(struct ikev2_sa *ike_sa, uint32_t id)
{
	struct ikev2_child_sa	* sa;

	for (sa = IKEV2_CHILD_LIST_FIRST(&ike_sa->children);
	     !IKEV2_CHILD_LIST_END(sa);
	     sa = IKEV2_CHILD_LIST_NEXT(sa)) {
		if (sa->is_initiator
		    && sa->message_id == id
		    && (sa->state == IKEV2_CHILD_STATE_WAIT_RESPONSE
			|| sa->state == IKEV2_CHILD_STATE_REQUEST_PENDING
			|| sa->state == IKEV2_CHILD_STATE_REQUEST_SENT
			/* A responder-initiated CHILD rekey under WITH_INTERMEDIATE
			 * lands while the child that owns this msgid is still in its
			 * SPI-pending window (GETSPI/GETSPI_DONE); the msgid was
			 * already reserved via ikev2_request_id(), so matching it
			 * here is precise and lets the exchange proceed instead of
			 * "no child SA for received message".  Exact-msgid + the
			 * is_initiator check keep this a strict match. */
			|| sa->state == IKEV2_CHILD_STATE_GETSPI
			|| sa->state == IKEV2_CHILD_STATE_GETSPI_DONE))
			return sa;
	}
	return 0;
}


static struct ikev2_child_sa *
ikev2_find_child_by_id(struct ikev2_sa *ike_sa, unsigned int id)
{
	struct ikev2_child_sa *sa;
	for (sa = IKEV2_CHILD_LIST_FIRST(&ike_sa->children);
	     !IKEV2_CHILD_LIST_END(sa);
	     sa = IKEV2_CHILD_LIST_NEXT(sa)) {
		if (sa->child_id == id)
			return sa;
	}
	return 0;
}

/*
 * Returns 1 if child_sa is a live member of ike_sa->children.
 * Used by async-DH done callbacks to validate child liveness.
 */
int
ikev2_child_sa_is_member(struct ikev2_sa *ike_sa,
			 struct ikev2_child_sa *child_sa)
{
	struct ikev2_child_sa *sa;

	if (ike_sa == NULL || child_sa == NULL)
		return 0;
	for (sa = IKEV2_CHILD_LIST_FIRST(&ike_sa->children);
	     !IKEV2_CHILD_LIST_END(sa);
	     sa = IKEV2_CHILD_LIST_NEXT(sa)) {
		if (sa == child_sa)
			return 1;
	}
	return 0;
}

struct ikev2_child_sa *
ikev2_find_child_sa_by_spi(struct ikev2_sa *ike_sa,
			   unsigned int protocol_id, uint32_t spi,
			   enum peer_mine which)
{
	struct ikev2_child_sa *child_sa;
	struct prop_pair *proposal;

	for (child_sa = IKEV2_CHILD_LIST_FIRST(&ike_sa->children);
	     !IKEV2_CHILD_LIST_END(child_sa);
	     child_sa = IKEV2_CHILD_LIST_NEXT(child_sa)) {
		if (child_sa->state != IKEV2_CHILD_STATE_MATURE)
			continue;

		proposal = (which == PEER) ?
		    child_sa->peer_proposal :
		    child_sa->my_proposal[1];
		assert(proposal != 0);
		for (; proposal; proposal = proposal->next) {
			struct isakmp_pl_p *prop;
			prop = proposal->prop;
			TRACE((PLOGLOC, "proto_id %d spi 0x%08x\n", prop->proto_id, get_uint32(prop + 1)));
			if (prop->proto_id == protocol_id
			    && get_uint32(prop + 1) == spi)
				return child_sa;
		}
	}
	return 0;
}

void
ikev2_wakeup_child_sa(struct ikev2_child_sa *child_sa)
{
	struct ikev2_sa *ike_sa;

	assert(child_sa != 0);
	ike_sa = child_sa->parent;
	switch (child_sa->state) {
	case IKEV2_CHILD_STATE_GETSPI_DONE:
		ikev2_createchild_initiator_send(ike_sa, child_sa);
		break;
	case IKEV2_CHILD_STATE_REQUEST_PENDING:
		if (!child_sa->callback) {
			isakmp_log(ike_sa, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "shouldn't happen: no callback\n");
			ikev2_child_state_set(child_sa,
					      IKEV2_CHILD_STATE_EXPIRED);
			break;
		}
		child_sa->callback(REQUEST_CALLBACK_CONTINUE, child_sa,
				   child_sa->callback_param);
		break;
	default:
		isakmp_log(ike_sa, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "shouldn't happen: unexpected child_sa state %d\n",
			   child_sa->state);
		break;
	}
}


#if 0
static struct sockaddr *
expand_addr(struct rc_addrlist *a, struct ikev2_sa *ike_sa)
{
	struct sockaddr *addr;
	struct rc_addrlist *addrlist;

	switch (a->type) {
	case RCT_ADDR_INET:
		addr = a->a.ipaddr;
		break;
	case RCT_ADDR_MACRO:
		if (rcs_getaddrlistbymacro(a->a.vstr, &addrlist) == 0) {
			if (addrlist->next) {
				isakmp_log(ike_sa, 0, 0, 0,
					   PLOG_INTWARN, PLOGLOC,
					   "macro expands to multiple addresses, only the first one is used.\n");
			}

			addr = rcs_sadup(addrlist->a.ipaddr);
			rcs_free_addrlist(addrlist);
		} else {
			isakmp_log(ike_sa, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "macro %.*s expansion failure\n",
				   (int)a->a.vstr->l, a->a.vstr->s);
			return NULL;
		}
		break;
	default:
		isakmp_log(ike_sa, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "peers_sa_ipaddr is unsupported address type (type %s)\n",
			   rct2str(a->type));
		return NULL;
		break;
	}

	return addr;
}
#endif


int
ikev2_child_getspi(struct ikev2_child_sa *child_sa)
{
	struct rcpfk_msg param;
	struct prop_pair *proto;
	struct rcf_policy *p;
	struct sockaddr *my_addr;
	struct sockaddr *peer_addr;
	struct sockaddr_storage my_ss, peer_ss;

	assert(child_sa->state == IKEV2_CHILD_STATE_IDLING);
	ikev2_child_state_set(child_sa, IKEV2_CHILD_STATE_GETSPI);

	memset(&param, 0, sizeof(param));
	param.seq = child_sa->sadb_request.seqno;

	assert(child_sa->selector->pl);
	param.samode = ike_ipsec_mode(child_sa->selector->pl);
	param.reqid = child_sa->selector->reqid;

	p = child_sa->selector->pl;

	/* Larval GETSPI SA must carry the same mark/if_id as the later ADD, or
	 * the marked-flow injection on the larval is ENOENT/ESRCH (if_xfrm keys
	 * the state on mark v = mark & mask). */
	param.mark      = p->mark;
	param.mark_mask = p->mark_mask;
	param.if_id     = p->if_id;

	/* SRC of inbound SA */
#if 0
	if (!LIST_EMPTY(&child_sa->lease_list)) {
		struct rcf_address *a;
		int prefixlen;

		a = LIST_FIRST(&child_sa->lease_list);

		/* multiple address not supported yet */
		assert(LIST_NEXT(a, link_sa) == 0);

		ikev2_cfg_addr2sockaddr((struct sockaddr *)&peer_ss,
					a, &prefixlen);
		peer_addr = (struct sockaddr *)&peer_ss;
	} else
#endif
		peer_addr = ike_determine_sa_endpoint(&peer_ss,
						      p->peers_sa_ipaddr,
						      child_sa->parent->remote);

	/* DST of inbound SA */
	my_addr = ike_determine_sa_endpoint(&my_ss,
					    p->my_sa_ipaddr,
					    child_sa->parent->local);

	if (peer_addr == NULL || my_addr == NULL)
		return -1;

	param.sa_src = peer_addr;
	param.sa_dst = my_addr;

	param.pref_src = 0;
	param.pref_dst = 0;

	param.ul_proto = child_sa->selector->upper_layer_protocol;

	assert(child_sa->my_proposal[1] != 0);

	/* for each proto in proposal */
	for (proto = child_sa->my_proposal[1]; proto; proto = proto->next) {
		if (get_uint32(proto->prop + 1) != 0) {
			/* user specified spi? */
			uint32_t spi = get_uint32(proto->prop + 1);
			isakmp_log(child_sa->parent, 0, 0, 0, PLOG_DEBUG,
				   PLOGLOC, "using specified spi %d (0x%08x)\n",
				   spi, spi);
			continue;
		}

		switch (proto->prop->proto_id) {
		case IKEV2PROPOSAL_ESP:
			param.satype = RCT_SATYPE_ESP;
			break;

		case IKEV2PROPOSAL_AH:
			param.satype = RCT_SATYPE_AH;
			break;

		default:
			goto unexpected_proto_id;
		}

		if (child_sa->sadb_request.method->getspi(&param) != 0) {
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "failed sending getspi\n");
			/* XXX continue? */
		}
	}

	return 0;

      unexpected_proto_id:
	isakmp_log(child_sa->parent, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC,
		   "internal error: unexpected proto_id (%d)\n",
		   proto->prop->proto_id);
	return -1;
}

/*ARGSUSED*/
int
ikev2_child_getspi_response(struct sadb_request *req,
			    struct sockaddr *src, struct sockaddr *dst,
			    unsigned int satype, uint32_t spi)
{
	struct ikev2_child_sa *child_sa;
	struct prop_pair *proposal;
	int proto;
	int found;
	int not_completed;

	child_sa = req->sa;
	assert(child_sa != 0);

	/*
	 * for each proposal,
	 * if satype matches, assign SPI
	 * if no corresponding proposal
	 * return -1;
	 */

	switch (satype) {
	case RCT_SATYPE_ESP:
		proto = IKEV2PROPOSAL_ESP;
		break;
	case RCT_SATYPE_AH:
		proto = IKEV2PROPOSAL_AH;
		break;
	default:
		goto invalid_param;
	}

	assert(child_sa->my_proposal[1] != 0);	/* only one proposal is generated from config,
						 * and it is in my_proposal[1] */

	found = FALSE;
	not_completed = FALSE;
	for (proposal = child_sa->my_proposal[1];
	     proposal;
	     proposal = proposal->next) {
		struct isakmp_pl_p *prop;
		assert(proposal->prop != 0);
		prop = proposal->prop;
		if (!found && prop->proto_id == proto) {
			assert(get_uint16(&prop->h.len) ==
			       sizeof(struct isakmp_pl_p) + sizeof(uint32_t));
			found = TRUE;
			put_uint32(prop + 1, spi);
		}
		if (get_uint32(prop + 1) == 0)
			not_completed = TRUE;
	}

	if (!found) {
		/* log it */
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "can't find correspoonding %s proposal\n",
			   satype == RCT_SATYPE_ESP ? "ESP" : "AH");
		return -1;
	}

	if (not_completed)
		return 0;

	ikev2_child_state_next(child_sa);

	return 0;

      invalid_param:
	isakmp_log(child_sa->parent, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC, "invalid value returned from pfkey\n");
	return -1;
}

/*
 * ikev2_child_getspi_done:
 *     called when initiator child_sa state changes to GETSPI_DONE
 */
static void
ikev2_child_getspi_done(struct ikev2_child_sa *child_sa)
{
	struct ikev2_sa *ike_sa;

	assert(child_sa->is_initiator);
	assert(child_sa->parent != 0);
	ike_sa = child_sa->parent;

	switch (ike_sa->state) {
	case IKEV2_STATE_IDLING:
		assert(ike_sa->is_initiator);
		ikev2_initiator_start(ike_sa);
		break;
	case IKEV2_STATE_ESTABLISHED:
		child_sa = ikev2_choose_pending_child(ike_sa, TRUE);
		if (child_sa)
			ikev2_wakeup_child_sa(child_sa);
		break;
	case IKEV2_STATE_DYING:
	case IKEV2_STATE_DEAD:
		/* parent expired while the child was in GETSPI state? */
		/* send error */
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "ike_sa expired while child is in GETSPI state\n");
		ikev2_child_abort(child_sa, ETIMEDOUT);
		break;
	default:
		/* probably multiple negotiations are going on */
		/* wait until ikev2_choose_pending_child() is called */
		TRACE((PLOGLOC, "%p pending\n", child_sa));
		break;
	}
	return;
}

static int
ikev2_sadb_update(struct ikev2_child_sa *child_sa, int inbound,
		  int (*update_func) (struct rcpfk_msg *),
		  struct rcpfk_msg *param, void *data)
{
	uint8_t **keypp = (uint8_t **)data;
	int err;
	struct rcf_ipsec *conf;

	/*
	 * (draft-17)
	 * If multiple IPsec protocols are negotiated, keying material is
	 * taken in the order in which the protocol headers will appear in
	 * the encapsulated packet.
	 *
	 * If a single protocol has both encryption and authentication keys,
	 * the encryption key is taken from the first octets of KEYMAT and
	 * the authentication key is taken from the next octets.
	 */

	/*
	 * (draft-17)
	 tunnel encapsulators and
	 decapsulators for all tunnel-mode Security Associations (SAs) created
	 by IKEv2 MUST support the ECN full-functionality option for tunnels
	 specified in [RFC3168] and MUST implement the tunnel encapsulation
	 and decapsulation processing specified in [RFC2401bis] to prevent
	 discarding of ECN congestion indications.
	 */
	/* thus don't specify SADB_SAFLAGS_NOECN */

	param->saflags = 0;
	/* RFC 7296 §3.3.2 / RFC 4303 §2.2.1 ESN: carry the negotiated
	 * extended-sequence flag into the kernel SA.  SADB_X_SAFLAGS_ESN
	 * (0x400, FreeBSD/OpenBSD sadb_sa_flags) is the portable bit; the
	 * XFRM backend maps it to XFRM_STATE_ESN + XFRMA_REPLAY_ESN_VAL. */
	if (child_sa->esn)
		param->saflags |= SADB_X_SAFLAGS_ESN;

	/*
	 * XXX hack for IKEv2 NAT-T initiator. as getspi is done
	 * before the natt ports are known, isakmp ports must be
	 * used to do update or add.
	 */
	param->flags = 0;
	if (child_sa->is_initiator)
		param->flags |= PFK_FLAG_NOPORTS;
#ifdef ENABLE_NATT
	/* RFC 8229 ESP-in-TCP: the parent's esp_tcp_encap knob selects the
	 * espintcp encap and the encap template's REAL TCP ports (the kernel
	 * finds the stream socket via inet_lookup_established(saddr,sport,
	 * daddr,dport) and requires the espintcp ULP on it) so ESP rides the
	 * same TCP stream as IKE -- the libreswan enable-tcp model.
	 * encap_type 7 = TCP_ENCAP_ESPINTCP (RFC 8229). */
	if (child_sa->parent && child_sa->parent->rmconf &&
	    ikev2_esp_tcp_encap(child_sa->parent->rmconf) == RCT_BOOL_ON) {
#ifndef UDP_ENCAP_ESPINTCP
#define UDP_ENCAP_ESPINTCP 7
#endif
		param->natt_type = UDP_ENCAP_ESPINTCP;
		{
			/* Resolve the parent IKE_SA's TCP stream.  The kernel's
			 * espintcp (RFC 8229) finds the ESP-carrying socket via
			 * inet_lookup_established((daddr,dport,saddr,sport)) from
			 * the encap template ports, so set them to the stream's
			 * REAL local/remote TCP ports (the peer port is the
			 * ephemeral one, not 4500), and load the espintcp ULP on
			 * the socket so the kernel accepts it (tcp_is_ulp_esp). */
			struct tcp_stream *ets =
			    ikev2_tcp_route(child_sa->parent, 1, NULL, NULL);
			if (ets != NULL) {
				in_port_t *lsp =
				    rcs_getsaport((struct sockaddr *)&ets->local);
				in_port_t *rsp =
				    rcs_getsaport((struct sockaddr *)&ets->remote);
				if (lsp && rsp) {
					param->natt_sport = *lsp;
					param->natt_dport = *rsp;
				}
				/* Load the kernel espintcp ULP + switch this
				 * stream to espintcp framing (bare-IKE writes,
				 * marker|payload reads) so inbound ESP-in-TCP
				 * on the IKE stream is decapped by xfrm.  The
				 * IKE_SA_INIT..AUTH exchange already ran on
				 * identical Len|0|IKE wire framing, so this is
				 * safe once the child SA is installed. */
				(void)tcp_stream_enable_espintcp(ets);
			}
		}
	} else if (child_sa->parent &&
	    (child_sa->parent->behind_nat ||
	     child_sa->parent->peer_behind_nat ||
	     ikev2_nat_traversal(child_sa->parent->rmconf) == RCT_NATT_FORCE ||
	     /* RFC 9329 IKE-over-TCP: the child ESP MUST be UDP-encapsulated
	      * on 4500.  A TCP-carried IKE_SA never sets behind_nat (NAT
	      * detection only runs on the UDP IKE path), so without this the
	      * child would install as plain ESP-in-IP while an interoperating
	      * peer (e.g. libreswan enable-tcp) sends ESP-in-UDP 4500, and
	      * the kernel's encap check (XfrmInStateMismatch) silently drops
	      * every inbound frame -> one-way data plane.  Key off the
	      * configured tcp_encap knob exactly like ikev2_sadb_natt_tcp_pin
	      * pins the 4500 sport/dport below. */
	     (child_sa->parent->rmconf &&
	      ikev2_tcp_encap(child_sa->parent->rmconf) == RCT_BOOL_ON))) {
#ifndef UDP_ENCAP_ESPINUDP
#define UDP_ENCAP_ESPINUDP 2
#endif
		param->natt_type = UDP_ENCAP_ESPINUDP;
	} else if (child_sa->parent) {
		/* Loud guard (canary, not a veto): a NAT-T IKE pair
		 * must leave UDP-ESP encap on the child SA.  The
		 * local 4500 port is the trigger — once we're
		 * multiplexing on 4500, NAT-T is in force regardless
		 * of what the peer port shows (it can differ during
		 * a MOBIKE migration), so rp is only sanity-checked.
		 * If the behind_nat/peer_behind_nat flags are lost
		 * (e.g. a rekeyed IKE SA that failed to inherit
		 * them), this child installs encap-less and the
		 * kernel's xfrm encap check (XfrmInStateMismatch)
		 * silently drops every ESP-in-UDP packet.  We still
		 * install -- a broken child beats killing the IKE
		 * SA outright -- but the data-plane death is named
		 * in the log instead of being debugged later. */
		in_port_t *lp = rcs_getsaport(child_sa->parent->local);
		in_port_t *rp = rcs_getsaport(child_sa->parent->remote);
		if (lp && rp && lp[0] == htons(4500))
			isakmp_log(child_sa->parent, 0, 0, 0,
			    PLOG_INTERR, PLOGLOC,
			    "ikev2_sadb_update: parent on 4500 but "
			    "behind_nat=%d peer_behind_nat=%d; "
			    "installing child WITHOUT UDP encap\n",
			    child_sa->parent->behind_nat,
			    child_sa->parent->peer_behind_nat);
	}
#endif

	param->wsize = ikev2_ipsec_window_size;

	conf = child_sa->selector->pl->ips;
	IPSEC_CONF(param->lft_hard_time, conf, ipsec_sa_lifetime_time, 0);
	IPSEC_CONF(param->lft_hard_bytes, conf, ipsec_sa_lifetime_byte, 0);

	/*
	 * XFRM flow selector / offload (Linux NETLINK_XFRM + FreeBSD
	 * SADB_X_EXT_IF_HW_OFFL). The mark/if_id live on the POLICY (the child
	 * flow); offload on the ESP SA. 0 / "" remain "unset": mark is masked
	 * (v = mark & mask) at the single emit point, and offload is requested
	 * by if_xfrm.c iff a device name is present.
	 */
	{
		struct rcf_policy *pl = child_sa->selector->pl;
		struct rcf_sa *esa;

		param->mark      = pl->mark;
		param->mark_mask = pl->mark_mask;
		param->if_id     = pl->if_id;
		/*
		 * Offload is per-SAX and only on the ESP SA: each state carries
		 * its NATURAL direction flag (inbound -> 2 XFRM_OFFLOAD_INBOUND,
		 * outbound -> 0). The config `dir` is a which-direction FILTER
		 * (dir in -> inbound only, dir out -> outbound only, omitted ->
		 * both). The device name decides whether offload is requested;
		 * offload_ifindex is resolved from the name at emit.
		 */
		esa = (param->satype == RCT_SATYPE_ESP && conf) ?
		      conf->sa_esp : NULL;
		if (esa && esa->offload_ifname[0] &&
		    (!esa->offload_dir_set ||
		     (inbound ? (esa->offload_flags == 2 /* XFRM_OFFLOAD_INBOUND */)
			      : (esa->offload_flags == 0)))) {
			strlcpy(param->offload_ifname, esa->offload_ifname,
				sizeof(param->offload_ifname));
			param->offload_flags = inbound ? 2 /* XFRM_OFFLOAD_INBOUND */ : 0;
			param->offload_ifindex = 0;
		}
	}
	param->lft_soft_time = param->lft_hard_time *
		(ikev2_lifetime_soft_factor +
		 ikev2_lifetime_soft_jitter * ((double)eay_random_uint32() /
					       UINT32_MAX));
	param->lft_soft_bytes =
		param->lft_hard_bytes * (ikev2_lifetime_soft_factor +
					 ikev2_lifetime_soft_jitter *
					 ((double)eay_random_uint32() /
					  UINT32_MAX));

	param->enckey = (caddr_t)*keypp;
	*keypp += param->enckeylen;
	param->authkey = (caddr_t)*keypp;
	*keypp += param->authkeylen;

	err = update_func(param);	/* update or add */

	return err;
}

/*ARGSUSED*/
static int
ikev2_update_response(struct sadb_request *req,
		      struct sockaddr *src, struct sockaddr *dst,
		      unsigned int satype, unsigned int samode, uint32_t spi)
{
	TRACE((PLOGLOC, "\n"));
	/*none*/
	return 0;
}

#ifdef ENABLE_NATT
static void
ikev2_sadb_natt_snapshot(struct rcpfk_msg *param,
    struct sockaddr *src, struct sockaddr *dst)
{
	in_port_t *sp, *dp;

	sp = rcs_getsaport(src);
	dp = rcs_getsaport(dst);
	if (sp)
		param->natt_sport = *sp;
	if (dp)
		param->natt_dport = *dp;
}
#endif

#ifdef ENABLE_NATT
/* IKE over TCP (RFC 9329): the IKE SA's endpoints carry the TCP stream's
 * ports (the initiator's connect source port, the responder's 4500
 * listener), but this child's ESP rides the kernel's UDP-encap socket on
 * 4500/4500.  Snapshotting the TCP peer port as natt_dport made the
 * responder send ESP-in-UDP to the initiator's TCP source port (500 when
 * it bound the IKE source, else an ephemeral port), so inbound ESP never
 * reached the initiator's encap socket.  Pin both encap ports to 4500. */
static void
ikev2_sadb_natt_tcp_pin(struct rcpfk_msg *param, struct ikev2_child_sa *child_sa)
{
	/* espintcp: the kernel finds the socket by the encap template's REAL
	 * TCP ports (inet_lookup_established), so never overwrite them with
	 * the UDP-NAT 4500/4500 pin below. */
	if (child_sa->parent && child_sa->parent->rmconf &&
	    ikev2_esp_tcp_encap(child_sa->parent->rmconf) == RCT_BOOL_ON)
		return;
	if (child_sa->parent && child_sa->parent->rmconf &&
	    ikev2_tcp_encap(child_sa->parent->rmconf) == RCT_BOOL_ON) {
		param->natt_sport = htons(IKEV2_UDP_PORT_NATT);
		param->natt_dport = htons(IKEV2_UDP_PORT_NATT);
	}
}
#endif

/*
 * ike_determine_sa_endpoint may return actual_addr in place (NULL
 * config or IP_RW). Copy before snapshot/zero so transport port-0
 * does not mutate parent IKE endpoints.
 */
static struct sockaddr *
ikev2_sadb_ep_copy(struct sockaddr_storage *ss, struct sockaddr *sa)
{
	if (sa == NULL)
		return NULL;
	if (sa == (struct sockaddr *)ss)
		return sa;
	memcpy(ss, sa, SA_LEN(sa));
	return (struct sockaddr *)ss;
}

static void
ikev2_sadb_zero_transport_ports(struct sockaddr *src, struct sockaddr *dst,
    rc_type mode)
{
	in_port_t *p;

	if (mode != RCT_IPSM_TRANSPORT)
		return;
	p = rcs_getsaport(src);
	if (p)
		*p = 0;
	p = rcs_getsaport(dst);
	if (p)
		*p = 0;
}


#ifdef ENABLE_NATT
/* N4: pass original TS addresses as SADB_X_EXT_NAT_T_OAI/OAR for checksum fixup. */
static void
ikev2_sadb_natt_oa(struct rcpfk_msg *param, struct ikev2_child_sa *child_sa,
    int outbound)
{
	struct ikev2_sa *ike_sa;
	struct sockaddr *my_oa, *peer_oa;

	if (param == NULL || child_sa == NULL || child_sa->parent == NULL)
		return;
	/* natt_type is assigned later in ikev2_sadb_update; pfkey only
	 * emits NAT_T_OA when natt_type is set, so fill the oa pointers
	 * unconditionally when originals are known. */
	ike_sa = child_sa->parent;
	my_oa = ike_sa->is_initiator ? ike_sa->oa_i : ike_sa->oa_r;
	peer_oa = ike_sa->is_initiator ? ike_sa->oa_r : ike_sa->oa_i;
	if (outbound) {
		if (my_oa) {
			memcpy(&param->sa_natoa_src_storage, my_oa, SA_LEN(my_oa));
			param->sa_natoa_src = (struct sockaddr *)&param->sa_natoa_src_storage;
		}
		if (peer_oa) {
			memcpy(&param->sa_natoa_dst_storage, peer_oa, SA_LEN(peer_oa));
			param->sa_natoa_dst = (struct sockaddr *)&param->sa_natoa_dst_storage;
		}
	} else {
		if (peer_oa) {
			memcpy(&param->sa_natoa_src_storage, peer_oa, SA_LEN(peer_oa));
			param->sa_natoa_src = (struct sockaddr *)&param->sa_natoa_src_storage;
		}
		if (my_oa) {
			memcpy(&param->sa_natoa_dst_storage, my_oa, SA_LEN(my_oa));
			param->sa_natoa_dst = (struct sockaddr *)&param->sa_natoa_dst_storage;
		}
	}
	if (param->sa_natoa_src || param->sa_natoa_dst)
		plog(PLOG_INFO, PLOGLOC, NULL,
		     "NAT-T OA for %s SA: src=%s dst=%s\n",
		     outbound ? "outbound" : "inbound",
		     param->sa_natoa_src ? rcs_sa2str_wop(param->sa_natoa_src) : "-",
		     param->sa_natoa_dst ? rcs_sa2str_wop(param->sa_natoa_dst) : "-");
}
#endif

static int
ikev2_sadb_outbound(struct ikev2_child_sa *child_sa, struct rcpfk_msg *param,
		    void *data)
{
	struct rcf_policy *p;
	struct sockaddr *my_addr;
	struct sockaddr *peer_addr;
	struct sockaddr_storage my_ss, peer_ss;

	p = child_sa->selector->pl;	/* policy */

	my_addr = ike_determine_sa_endpoint(&my_ss,
					    p->my_sa_ipaddr,
					    child_sa->parent->local);
	if (my_addr == NULL)
		return -1;

	peer_addr = ike_determine_sa_endpoint(&peer_ss,
					      p->peers_sa_ipaddr,
					      child_sa->parent->remote);
	if (peer_addr == NULL)
		return -1;
	my_addr = ikev2_sadb_ep_copy(&my_ss, my_addr);
	peer_addr = ikev2_sadb_ep_copy(&peer_ss, peer_addr);

#ifdef ENABLE_NATT
	ikev2_sadb_natt_snapshot(param, my_addr, peer_addr);
	ikev2_sadb_natt_tcp_pin(param, child_sa);
	ikev2_sadb_natt_oa(param, child_sa, 1);
#endif
	ikev2_sadb_zero_transport_ports(my_addr, peer_addr,
	    ike_ipsec_mode(p));
	param->sa_src = my_addr;
	param->sa_dst = peer_addr;
	if (child_sa->install_out_src)
		rc_free(child_sa->install_out_src);
	if (child_sa->install_out_dst)
		rc_free(child_sa->install_out_dst);
	child_sa->install_out_src = rcs_sadup(my_addr);
	child_sa->install_out_dst = rcs_sadup(peer_addr);

	/* Linux XFRM: carry the inner traffic-selector family on the tunnel SA
	 * so the v6 SPD policy can bind it.  fill_usersa() only stamps a
	 * non-empty sel when sp_src/sp_dst are present, and otherwise falls
	 * back to the SA-endpoint family (0.0.0.0/0 for a v4 SA pair) — that
	 * drops the v6 selector in IPv6-over-IPv4 (FreeBSD's PF_KEY carries it
	 * from the acquire, Linux does not).  Only set it when the selector
	 * family differs from the SA endpoints: the v4-in-v4 path keeps its
	 * template+reqid 0/0 binding (Cilium/kernel practice; an inner /32
	 * would over-constrain).  fill_selector() derives the family from
	 * sp_src/sp_dst and leaves prefix at 0 when pref_* is 0, producing
	 * the canonical xfrm tunnel sel ::/0 that the CPL X6 gate checks. */
	if (child_sa->selector && child_sa->selector->src &&
	    child_sa->selector->dst &&
	    child_sa->selector->src->a.ipaddr &&
	    child_sa->selector->dst->a.ipaddr &&
	    child_sa->selector->src->a.ipaddr->sa_family !=
	    my_addr->sa_family) {
		param->sp_src = child_sa->selector->src->a.ipaddr;
		param->sp_dst = child_sa->selector->dst->a.ipaddr;
	}

	/* KAME/USAGI PF_KEY checks prefixes eventhough it does not use
	 * them for SADB_ADD/UPDATE.  we need to fill with some sane value
	 * here
	 */
	param->pref_src = 0;
	param->pref_dst = 0;

	return ikev2_sadb_update(child_sa, 0,		/* outbound SA */
				 child_sa->sadb_request.method->add_outbound,
				 param, data);
}

static int
ikev2_sadb_inbound(struct ikev2_child_sa *child_sa, struct rcpfk_msg *param,
		   void *data)
{
	struct rcf_policy *p;
	struct sockaddr *my_addr;
	struct sockaddr *peer_addr;
	struct sockaddr_storage my_ss, peer_ss;

	p = child_sa->selector->pl;

	my_addr = ike_determine_sa_endpoint(&my_ss,
					    p->my_sa_ipaddr,
					    child_sa->parent->local);
	if (my_addr == NULL)
		return -1;

	peer_addr = ike_determine_sa_endpoint(&peer_ss,
					      p->peers_sa_ipaddr,
					      child_sa->parent->remote);
	if (peer_addr == NULL)
		return -1;
	my_addr = ikev2_sadb_ep_copy(&my_ss, my_addr);
	peer_addr = ikev2_sadb_ep_copy(&peer_ss, peer_addr);

#ifdef ENABLE_NATT
	ikev2_sadb_natt_snapshot(param, peer_addr, my_addr);
	ikev2_sadb_natt_tcp_pin(param, child_sa);
	ikev2_sadb_natt_oa(param, child_sa, 0);
#endif
	ikev2_sadb_zero_transport_ports(peer_addr, my_addr,
	    ike_ipsec_mode(p));
	param->sa_src = peer_addr;
	param->sa_dst = my_addr;
	if (child_sa->install_in_src)
		rc_free(child_sa->install_in_src);
	if (child_sa->install_in_dst)
		rc_free(child_sa->install_in_dst);
	child_sa->install_in_src = rcs_sadup(peer_addr);
	child_sa->install_in_dst = rcs_sadup(my_addr);
	param->pref_src = 0;
	param->pref_dst = 0;

	/* Inbound counterpart of the outbound SA: carry the v6 inner
	 * selector on the tunnel SA when it differs from the v4 SA
	 * endpoints (see ikev2_sadb_outbound for the rationale). */
	if (child_sa->selector && child_sa->selector->src &&
	    child_sa->selector->dst &&
	    child_sa->selector->src->a.ipaddr &&
	    child_sa->selector->dst->a.ipaddr &&
	    child_sa->selector->src->a.ipaddr->sa_family !=
	    my_addr->sa_family) {
		param->sp_src = child_sa->selector->src->a.ipaddr;
		param->sp_dst = child_sa->selector->dst->a.ipaddr;
	}

	param->seq = child_sa->sadb_request.seqno;

	return ikev2_sadb_update(child_sa, 1,		/* inbound SA */
				 child_sa->sadb_request.method->update_inbound,
				 param, data);
}

static int
calculate_keylen(struct ikev2_child_sa *child_sa, struct rcpfk_msg *param,
		 void *data)
{
	int *keylen = (int *)data;

	*keylen += param->enckeylen + param->authkeylen;
	return 0;
}

static int
ikev2_add_ipsec_sa(struct ikev2_child_sa *child_sa,
		   struct ikev2_child_param *child_param,
		   struct prop_pair *matching_peer_proposal,
		   struct prop_pair *matching_my_proposal)
{
	int err = 0;
	int required_len;
	uint8_t *keyptr;
	rc_vchar_t *keymat = 0;

	/* scan the proposal tree to calculate required key length */
	required_len = 0;
	if (ikev2_proposal_to_ipsec(child_sa, child_param, matching_my_proposal,
				    calculate_keylen, &required_len)) {
		err = IKEV2_NO_PROPOSAL_CHOSEN;
		goto bailout;
	}

	/* then compute keymat.  "2 *" for inbound and outbound */
	{
		/* nonce-fingerprint: the responder rekey MUST keymat with
		 * the fresh CREATE_CHILD nonces (RFC 7296 2.17), while
		 * the AUTH child uses the IKE_SA_INIT nonces.  Log the
		 * first 4 bytes of what we feed vs the parent's INIT
		 * nonces, so a stale-nonce bug (identical observed
		 * symptom: AUTH child works, every rekey diverges) is
		 * visible in one line. */
		char ni_h[12], nr_h[12], pni_h[12], pnr_h[12];
		size_t i;
		for (i = 0; i < 4; i++) {
			snprintf(&ni_h[i*2], 3, "%02x",
			    child_sa->n_i && i < child_sa->n_i->l ?
			    ((u_char *)child_sa->n_i->v)[i] : 0);
			snprintf(&nr_h[i*2], 3, "%02x",
			    child_sa->n_r && i < child_sa->n_r->l ?
			    ((u_char *)child_sa->n_r->v)[i] : 0);
		}
		for (i = 0; i < 4; i++) {
			snprintf(&pni_h[i*2], 3, "%02x",
			    child_sa->parent->n_i && i < child_sa->parent->n_i->l ?
			    ((u_char *)child_sa->parent->n_i->v)[i] : 0);
			snprintf(&pnr_h[i*2], 3, "%02x",
			    child_sa->parent->n_r && i < child_sa->parent->n_r->l ?
			    ((u_char *)child_sa->parent->n_r->v)[i] : 0);
		}
		ni_h[8] = '\0'; nr_h[8] = '\0';
		pni_h[8] = '\0'; pnr_h[8] = '\0';
		isakmp_log(child_sa->parent, 0, 0, 0, PLOG_DEBUG, PLOGLOC,
		    "CHILD keymat nonces n_i=%s n_r=%s parent_n_i=%s "
		    "parent_n_r=%s\n", ni_h, nr_h, pni_h, pnr_h);
#ifdef WITH_KEYMAT_ORACLE
		if (child_sa->g_ir) {
			char gir_h[70];
			size_t l = child_sa->g_ir->l < 16 ?
			    child_sa->g_ir->l : 16;
			for (i = 0; i < l; i++)
				snprintf(&gir_h[i * 2], 3, "%02x",
				    ((u_char *)child_sa->g_ir->v)[i]);
			gir_h[l * 2] = '\0';
			isakmp_log(child_sa->parent, 0, 0, 0, PLOG_DEBUG,
			    PLOGLOC,
			    "CHILD keymat g_ir_prefix=%s len=%zu\n",
			    gir_h, child_sa->g_ir->l);
		}
#endif /* WITH_KEYMAT_ORACLE */
	}
	keymat = compute_keymat(child_sa->parent, child_sa->g_ir,
				2 * required_len, child_sa->n_i, child_sa->n_r,
				child_sa->addke_sk);
	if (!keymat) {
		err = ISAKMP_INTERNAL_ERROR;
		goto bailout;
	}

	/* responder-rekey diagnostics: full keymat sha-256 so the
	 * derived child keys of a failed iOS rekey can be compared
	 * against a working (initiator-path) rekey of the same SA.
	 * Also fingerprint the SK_d and prf actually consumed, so a
	 * child rekey computed against a rekeyed IKE SA can be
	 * verified to use that session's own keys (not a stale
	 * parent).
	 *
	 * Gate the whole block on the same rc_log the isakmp_log()
	 * calls below resolve to: the hashing is pure diagnostic
	 * overhead on the rekey hot path, and the digests are
	 * key-material-derived, so neither should run when debug
	 * logging is off. */
#ifdef WITH_KEYMAT_ORACLE
	{
		struct rc_log *log = 0;
		if (child_sa->parent)
			log = ikev2_plog(child_sa->parent->rmconf);
		if (plog_need_logging(PLOG_DEBUG, log)) {
			rc_vchar_t *dm = eay_sha2_256_one(keymat);
			char hx[80];
			size_t i;
			if (dm) {
				size_t hl = dm->l < 32 ? dm->l : 32;
				for (i = 0; i < hl && i * 2 + 2 < sizeof(hx); i++)
					snprintf(&hx[i * 2], 3, "%02x",
					    ((u_char *)dm->v)[i]);
				hx[i * 2] = '\0';
				rc_vfree(dm);
			} else {
				hx[0] = '?';
				hx[1] = '\0';
			}
			isakmp_log(child_sa->parent, 0, 0, 0, PLOG_DEBUG, PLOGLOC,
			    "CHILD_RESP keymat len=%zu sha256=%s g_ir_present=%s "
			    "prf=%s\n",
			    keymat->l, hx,
			    child_sa->g_ir ? "Y" : "n",
			    child_sa->parent && child_sa->parent->prf ?
			    child_sa->parent->prf->method->name : "?");
			/* hashes of the two KEYMAT halves (inbound/outbound
			 * key slices) so the pfkey install can be checked
			 * against the kernel's actual keys via
			 * `ip xfrm state` (which prints full key bytes). */
			if (keymat->l >= 16) {
				rc_vchar_t *h1 = eay_sha2_256_one(
				    rc_vnew(keymat->v,
				    64 < keymat->l ? 64 : keymat->l));
				rc_vchar_t *h2 = NULL;
				char hx1[80], hx2[80];
				hx1[0] = '?'; hx1[1] = '\0';
				hx2[0] = '?'; hx2[1] = '\0';
				if (h1) {
					for (i = 0; i < 16; i++)
						snprintf(&hx1[i * 2], 3, "%02x",
						    ((u_char *)h1->v)[i]);
					hx1[32] = '\0';
					rc_vfreez(h1);
				}
				if (keymat->l > 64) {
					h2 = eay_sha2_256_one(rc_vnew(
					    &((u_char *)keymat->v)[64],
					    keymat->l - 64));
					if (h2) {
						for (i = 0; i < 16; i++)
							snprintf(&hx2[i * 2], 3,
							    "%02x",
							    ((u_char *)h2->v)[i]);
						hx2[32] = '\0';
						rc_vfreez(h2);
					}
				}
				isakmp_log(child_sa->parent, 0, 0, 0,
				    PLOG_DEBUG, PLOGLOC,
				    "CHILD_RESP keymat halves sha256=%s %s\n",
				    hx1, hx2);
			}
		}
	}
#endif /* WITH_KEYMAT_ORACLE */

	/*
	 * call sequence:
	 * ikev2_proposal_to_ipsec()
	 *   -> ikev2_sadb_inbound()/outbound()
	 *     -> ikev2_sadb_update()
	 *       -> sadb_add() / sadb_update()
	 */

	/* (draft-17)
	 * All keys for SAs carrying data from the initiator to the responder
	 * are taken before SAs going in the reverse direction.
	 */
	keyptr = (uint8_t *)keymat->v;
	if (ikev2_proposal_to_ipsec(child_sa, child_param,
				    (child_sa->is_initiator ? matching_peer_proposal :
				     matching_my_proposal),
				    (child_sa->is_initiator ? ikev2_sadb_outbound :
				     ikev2_sadb_inbound),
				    &keyptr)) {
		err = IKEV2_NO_PROPOSAL_CHOSEN;
		goto bailout;
	}

	if (ikev2_proposal_to_ipsec(child_sa, child_param,
				    (child_sa->is_initiator ? matching_my_proposal :
				     matching_peer_proposal),
				    (child_sa->is_initiator ? ikev2_sadb_inbound :
				     ikev2_sadb_outbound),
				    &keyptr)) {
		err = IKEV2_NO_PROPOSAL_CHOSEN;
		goto bailout;
	}

      bailout:
	if (keymat)
		rc_vfreez(keymat);
	return err;
}

/*
 * update the ipsec SA of initiator child_sa
 *
 * Returns 0 on success (child installed and moved to MATURE, or the
 * ADDKE followup deferred the install and the child is left pending),
 * -1 if the install failed and the child was aborted.  The caller MUST
 * honour this: on -1 it must not treat the exchange as succeeded (no
 * initiator rekey finalize, no old-child delete), because the new SA was
 * never established.
 */
int
ikev2_update_child(struct ikev2_child_sa *child_sa,
		   struct ikev2_payload_header *sa_r2,
		   struct ikev2_payload_header *ts_i,
		   struct ikev2_payload_header *ts_r,
		   struct ikev2_child_param *param)
{
	/*
	 * Called for the IKE_AUTH child and for CREATE_CHILD_SA responses
	 * alike, so it must not touch in_ike_auth: the IKE_AUTH send paths
	 * set it (initiator_state1_send, ikev2_responder_state1_send),
	 * and a CREATE_CHILD_SA child is never an IKE_AUTH child.
	 */
	struct prop_pair **parsed_sa;
	struct prop_pair *matching_proposal = 0;
	struct prop_pair *matching_my_proposal = 0;
	struct prop_pair **new_my_proposal_list = 0;
#ifdef notyet
	rc_vchar_t *g_ir;
#endif
	int err = 0;
	int fail = 0;

	/* update IPsec SA with received parameter */

	parsed_sa = ikev2_parse_sa(&ikev2_createchild_doi, sa_r2);
	if (!parsed_sa) {
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_PROTOERR, PLOGLOC,
			   "failed to parse SA payload\n");
		err = IKEV2_INVALID_SYNTAX;
		goto abort;
	}

	/* initiator: the responder may not select a disallowed transform */
	ikev2_proplist_filter_deprecated(child_sa->parent->rmconf, parsed_sa);
	matching_proposal =
		ikev2_find_match(child_sa->my_proposal, parsed_sa, PEER);
	if (!matching_proposal) {
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_PROTOERR, PLOGLOC,
			   "peer response does not match my proposal\n");
		err = IKEV2_NO_PROPOSAL_CHOSEN;
		goto abort;
	}

	/* find match to copy my SPI */
	matching_my_proposal =
		ikev2_find_match(child_sa->my_proposal, parsed_sa, MINE);
	if (!matching_my_proposal) {
		/* shouldn't happen */
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "shouldn't happen: failed ikev2_find_match\n");
		err = -1;
		goto abort;
	}

#ifdef ENABLE_NATT
    if (ikev2_addr_substitute(child_sa, ts_i, ts_r) != 0)
    {
        plog(PLOG_INFO, PLOGLOC, NULL,
             "Could not perform address substitution on initiator's side\n");
        err = -1;
        goto abort;
    }
#endif

	/* confirm TSi and TSr do not contradict with my proposal */
	switch (ikev2_confirm_ts(ts_i, ts_r, child_sa->selector)) {
	case -1:
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_PROTOERR, PLOGLOC,
			   "responder's TSi does not match my selector\n");
		err = IKEV2_NO_PROPOSAL_CHOSEN;
		goto abort;
	case -2:
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_PROTOERR, PLOGLOC,
			   "responder's TSr does not match my selector\n");
		err = IKEV2_NO_PROPOSAL_CHOSEN;
		goto abort;
	default:
		break;
	}
	if (child_sa->selector->next) {
		switch (ikev2_confirm_ts(ts_i, ts_r, child_sa->selector->next)) {
		case -1:
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_PROTOERR, PLOGLOC,
				   "responder's TSi does not match my selector\n");
			err = IKEV2_NO_PROPOSAL_CHOSEN;
			goto abort;
		case -2:
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_PROTOERR, PLOGLOC,
				   "responder's TSr does not match my selector\n");
			err = IKEV2_NO_PROPOSAL_CHOSEN;
			goto abort;
		default:
			break;
		}
	}

	/*
	 * child_sa->src = ts_to_addr(ts_i);
	 * child_sa->dst = ts_to_addr(ts_r);
	 */

	if (ike_ipsec_mode(child_sa->selector->pl) != (param->use_transport_mode
						       ? RCT_IPSM_TRANSPORT
						       : RCT_IPSM_TUNNEL)) {
		TRACE((PLOGLOC, "ipsec_mode mismatch\n"));
		if (ikev2_selector_check(child_sa->parent->rmconf) == RCT_PCT_EXACT) {
			isakmp_log(child_sa->parent, 0, 0, 0, PLOG_PROTOERR,
				   PLOGLOC, "mode mismatch: peer %s mine %s\n",
				   (param->use_transport_mode ? "transport" :
				    "tunnel"),
				   (ike_ipsec_mode(child_sa->selector->pl) ==
				    RCT_IPSM_TRANSPORT ? "transport" :
				    "tunnel"));
			goto abort;
		}
		TRACE((PLOGLOC, "obeying peer request (%s)\n",
		       child_sa->child_param.
		       use_transport_mode ? "transport" : "tunnel"));
	}

#ifdef notyet
	g_ir = 0;
	/* if (ke_i && ke_r) g_ir = g^i^r */
#endif

	/* replace my_proposal with matching_my_proposal */
	new_my_proposal_list = proplist_new();
	if (!new_my_proposal_list)
		goto abort_nomem;
	new_my_proposal_list[1] = matching_my_proposal;
	matching_my_proposal = 0;
	proplist_discard(child_sa->my_proposal);
	child_sa->my_proposal = new_my_proposal_list;
	new_my_proposal_list = 0;

	/* remember peer proposal */
	assert(child_sa->peer_proposal == 0);
	child_sa->peer_proposal = matching_proposal;
	matching_proposal = 0;

#ifdef WITH_ADDKE
	/*
	 * RFC 9370 initiator side: we proposed ADDKE (ADDKE1..ADDKE7
	 * transforms in MINE via esp_addke_alg).  If the peer response
	 * echoes one or more of them, the child keys must wait for the
	 * IKE_FOLLOWUP_KE exchanges -- one round per echoed ADDKE
	 * transform type, in Transform Type order (RFC 9370 s2.2.1).
	 * Generate the round-0 ML-KEM keypair now, send the first
	 * followup request, and defer ikev2_add_ipsec_sa until the last
	 * round's response supplies the accumulated SK(1..n).
	 */
	if (child_sa->my_proposal && child_sa->my_proposal[1]) {
		int nrounds = 0;

		/* one round per echoed ADDKE1..ADDKE7 type; NONE is not a
		 * round (RFC 9370 s2.2.1).  A response repeating a method
		 * MUST be treated as failed with no IKE_FOLLOWUP_KE (s2.2.2). */
		if (ikev2_addke_collect_rounds(child_sa->peer_proposal,
					       child_sa->addke_methods,
					       &nrounds, NULL) < 0) {
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_PROTOERR, PLOGLOC,
				   "responder chose a key exchange method "
				   "more than once (RFC 9370 s2.2.2); "
				   "failing the exchange\n");
			child_sa->addke_nrounds = 0;
			goto abort;
		}
		child_sa->addke_nrounds = nrounds;
		child_sa->addke_round = 0;
		if (nrounds > 0) {
			rc_vchar_t *pub = NULL;
			unsigned int method = child_sa->addke_methods[0];

			if (ikev2_addke_round_keygen(child_sa, method,
						     &pub) == 0 && pub) {
				child_sa->addke_pending = 1;
				/* RFC 9370 s2.2.4: echo the responder-chosen link the
				 * CREATE_CHILD_SA response carried in N(16441); only mint a
				 * fresh link when the peer sent none. */
				if (child_sa->addke_link == NULL)
					child_sa->addke_link = random_bytes(16);
				child_sa->addke_method = method;
				TRACE((PLOGLOC,
				       "initiator: negotiated %d ADDKE round(s) "
				       "(round 0 method %u); sending "
				       "IKE_FOLLOWUP_KE\n",
				       nrounds, method));
				if (ikev2_initiator_followup_send(child_sa,
								   pub) != 0) {
					isakmp_log(child_sa->parent, 0, 0, 0,
					    PLOG_INTERR, PLOGLOC,
					    "failed sending IKE_FOLLOWUP_KE\n");
					rc_vfree(pub);
					ikev2_addke_round_state_clear(child_sa);
					child_sa->addke_pending = 0;
					goto abort;
				}
				rc_vfree(pub);
				/* arm the followup-wait timeout */
				ikev2_child_addke_arm_timeout(child_sa);
				/* child stays pending; keys land via
				 * ikev2_initiator_followup_complete() */
				ikev2_child_state_set(child_sa,
						IKEV2_CHILD_STATE_WAIT_RESPONSE);
				goto done;
			}
			rc_vfree(pub);
		}
	}
#endif

	err = ikev2_add_ipsec_sa(child_sa, param, child_sa->peer_proposal,
				 child_sa->my_proposal[1]);
	if (err) {
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC, "failed creating ipsec SA\n");
		goto abort;
	}

	ikev2_child_state_set(child_sa, IKEV2_CHILD_STATE_MATURE);

	ikev2_child_start_lifetime_timer(child_sa);
	ikev2_child_maybe_initial_ke(child_sa);

      done:
	if (new_my_proposal_list)
		proplist_discard(new_my_proposal_list);
	if (matching_my_proposal)
		proppair_discard(matching_my_proposal);
	if (matching_proposal)
		proppair_discard(matching_proposal);
	if (parsed_sa)
		proplist_discard(parsed_sa);
	return (fail ? -1 : 0);

      abort_nomem:
	isakmp_log(child_sa->parent, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC, "failed allocating memory\n");
      abort:
	fail = 1;
	ikev2_child_abort(child_sa, ECONNREFUSED);	/* ??? */

#if 0				/* not sure whether this is correct */
	int i;

	/* notify err */
	if (err <= 0)
		err = IKEV2_INVALID_SYNTAX;
	for (i = 0; i < 255; ++i) {
		struct prop_pair *proposal;

		proposal = parsed_sa[i];
		if (proposal) {
			struct isakmp_pl_p *prop;
			unsigned int proto;
			uint8_t *spi;
			size_t spi_size;
			struct ikev2_payloads *payl;

			prop = proposal->prop;
			assert(prop != 0);
			proto = prop->proto_id;
			if (proto != IKEV2PROPOSAL_ESP)
				continue;

			assert(IKEV2PROPOSAL_ESP == IKEV2_NOTIFY_PROTO_ESP);
			spi = (uint8_t *)(prop + 1);
			spi_size = prop->spi_size;

			payl = racoon_malloc(sizeof(struct ikev2_payloads));
			ikev2_payloads_init(payl);
			ikev2_payloads_push(payl, IKEV2_PAYLOAD_NOTIFY,
					    ikev2_delete_payload(proto,
								 spi_size, 1,
								 spi),
					    TRUE);
			informational_initiator_notify(child_sa->parent, payl);
			break;
		}
	}
#endif
	goto done;
}

/* #if defined(__FreeBSD__) || defined(__NetBSD__) */
/*
 * timer callback for child_sa expiration — rekey at soft lifetime
 * instead of DELETE (Apple does not CREATE_CHILD first).
 */
/*
 * initial_child_ke immediate (and childless when the IKE SA was not
 * childless): the IKE_AUTH child is keyed from SKEYSEED only (RFC 7296
 * s1.2) and cannot run additional key exchanges (RFC 9370 s2.2.2).  Rekey
 * it with CREATE_CHILD_SA as soon as it is installed; that rekey carries
 * KE (ikev2_child_add_rekey_dh force) plus the configured esp_addke_alg
 * type-6 transforms.  The 1 s delay lets an IKE_AUTH response go out
 * first when we are the responder.  Configure it on one peer only; with
 * both sides rekeying at once the RFC 7296 s2.8.1 collision rules apply.
 */
static void
ikev2_child_maybe_initial_ke(struct ikev2_child_sa *child_sa)
{
	rc_type mode;

	if (!child_sa || !child_sa->in_ike_auth || !child_sa->parent)
		return;
	mode = ikev2_initial_child_ke(child_sa);
	if (mode == RCT_ICKE_OFF)
		return;
	isakmp_log(child_sa->parent, 0, 0, 0, PLOG_INFO, PLOGLOC,
		   "initial_child_ke %s: rekeying the IKE_AUTH child %p now "
		   "so it gets its own key exchange\n",
		   rct2str(mode), child_sa);
	ikev2_child_arm_expire(child_sa, 1);
}

/*
 * RFC 6023 s3: after a childless IKE_AUTH the first child, whose SPI the
 * kernel already allocated (GETSPI_DONE), is negotiated with
 * CREATE_CHILD_SA.  Its proposal was built for IKE_AUTH
 * (ikev2_ipsec_conf_to_proplist(..., FALSE): no D-H, no type-6), so a
 * CREATE_CHILD_SA sent from it would carry no KE.  Rebuild it as a
 * CREATE_CHILD_SA proposal (D-H from kmp_dh_group, plus esp_addke_alg
 * type-6 now that the IKE SA is ESTABLISHED) and carry the GETSPI SPIs
 * over, per protocol.  Returns 0 on success, -1 if the old proposal was
 * kept.
 */
int
ikev2_child_childless_prepare(struct ikev2_child_sa *child_sa)
{
	struct prop_pair **np, *p, *q;
	int i;

	if (!child_sa || !child_sa->my_proposal || !child_sa->my_proposal[1])
		return -1;
	child_sa->in_ike_auth = 0;
	np = ikev2_ipsec_conf_to_proplist(child_sa, TRUE);
	if (!np) {
		isakmp_log(child_sa->parent, 0, 0, 0, PLOG_INTERR, PLOGLOC,
			   "childless: failed rebuilding the first child's "
			   "proposal; sending it without KE\n");
		return -1;
	}
	for (i = 1; i < MAXPROPPAIRLEN; ++i) {
		for (p = np[i]; p; p = p->next) {
			uint32_t spi = 0;

			if (!p->prop || p->prop->spi_size != sizeof(uint32_t))
				continue;
			for (q = child_sa->my_proposal[i] ?
			     child_sa->my_proposal[i] : child_sa->my_proposal[1];
			     q && spi == 0; q = q->next)
				if (q->prop && q->prop->proto_id == p->prop->proto_id)
					spi = get_uint32(q->prop + 1);
			for (q = child_sa->my_proposal[1]; q && spi == 0;
			     q = q->next)
				if (q->prop && q->prop->proto_id == p->prop->proto_id)
					spi = get_uint32(q->prop + 1);
			put_uint32(p->prop + 1, spi);
		}
	}
	proplist_discard(child_sa->my_proposal);
	child_sa->my_proposal = np;
	isakmp_log(child_sa->parent, 0, 0, 0, PLOG_INFO, PLOGLOC,
		   "childless: sending the first child %p as CREATE_CHILD_SA "
		   "(D-H %s)\n", child_sa,
		   ikev2_child_dhdef(np[1], NULL) ? "offered" : "not configured");
	return 0;
}

static void
ikev2_child_start_lifetime_timer(struct ikev2_child_sa *child_sa)
{
	struct rcf_ipsec *conf;
	unsigned int lifetime;
	int soft;

	if (!child_sa || !child_sa->selector || !child_sa->selector->pl)
		return;
	if (child_sa->timer)
		return;

	conf = child_sa->selector->pl->ips;
	IPSEC_CONF(lifetime, conf, ipsec_sa_lifetime_time, 0);
	if (child_sa->internal_address_expiry > 0 &&
	    child_sa->internal_address_expiry < lifetime)
		lifetime = child_sa->internal_address_expiry;
	if (lifetime == 0)
		return;
	soft = lifetime * (ikev2_lifetime_soft_factor +
	    ikev2_lifetime_soft_jitter *
	    ((double)eay_random_uint32() / UINT32_MAX));
	if (soft <= 0)
		soft = lifetime;

	/*
	 * Optional early initiator rekey (ikev2_child_rekey_floor).
	 * 0 = off.  Positive: cap CP children only.  Default off so a
	 * peer (iOS ~1440s) can initiate CREATE_CHILD as responder.
	 */
	if (ikev2_child_rekey_floor > 0 &&
	    !LIST_EMPTY(&child_sa->lease_list) &&
	    soft > ikev2_child_rekey_floor)
		soft = ikev2_child_rekey_floor;
	TRACE((PLOGLOC, "child %p lifetime %u soft %d\n",
	    child_sa, lifetime, soft));
	child_sa->timer =
	    sched_new(soft, ikev2_child_expire_callback, child_sa);
	if (!child_sa->timer)
		isakmp_log(child_sa->parent, 0, 0, 0,
		    PLOG_INTERR, PLOGLOC, "failed allocating memory\n");
}

void
ikev2_child_arm_expire(struct ikev2_child_sa *child_sa, time_t seconds)
{
	if (!child_sa)
		return;
	if (child_sa->timer)
		SCHED_KILL(child_sa->timer);
	if (seconds < 1)
		seconds = 1;
	child_sa->timer =
	    sched_new(seconds, ikev2_child_expire_callback, child_sa);
}

static void
ikev2_child_expire_callback(void *param)
{
	struct ikev2_child_sa *child_sa;
	struct prop_pair *proposal;
	uint32_t spi = 0;
	rc_type satype = RCT_SATYPE_ESP;

	child_sa = (struct ikev2_child_sa *)param;
	SCHED_KILL(child_sa->timer);
	if (child_sa->state != IKEV2_CHILD_STATE_MATURE)
		return;
	if (child_sa->rekey_inprogress)
		return;
	if (!child_sa->my_proposal)
		goto expire;
	for (proposal = child_sa->my_proposal[1];
	     proposal; proposal = proposal->next) {
		struct isakmp_pl_p *prop = proposal->prop;

		if (!prop)
			continue;
		if (prop->proto_id == IKEV2PROPOSAL_ESP) {
			spi = get_uint32(prop + 1);
			satype = RCT_SATYPE_ESP;
			break;
		}
		if (prop->proto_id == IKEV2PROPOSAL_AH && spi == 0) {
			spi = get_uint32(prop + 1);
			satype = RCT_SATYPE_AH;
		}
	}
	if (spi == 0)
		goto expire;
	isakmp_log(child_sa->parent, 0, 0, 0, PLOG_INFO, PLOGLOC,
	    "child_sa %p soft lifetime: rekey spi=0x%08x\n",
	    child_sa, spi);
	child_sa->rekey_inprogress = TRUE;
	ikev2_rekey_childsa(child_sa, satype, spi);
	return;
 expire:
	ikev2_expire_child(child_sa);
}
/* #endif */

/*
 * Child SA whose local (inbound) SPI is spi (network order) for proto
 * IKEV2PROPOSAL_ESP/AH, or NULL.  my_proposal[1] holds the SPIs we chose,
 * the same list ikev2_expired() matches inbound expires against.
 */
struct ikev2_child_sa *
ikev2_find_child_by_inbound_spi(uint32_t spi, int proto)
{
	struct ikev2_sa *sa;
	struct ikev2_child_sa *c;
	struct prop_pair *p;

	for (sa = IKEV2_SA_LIST_FIRST(&ikev2_sa_list); sa;
	     sa = IKEV2_SA_LIST_NEXT(sa)) {
		for (c = IKEV2_CHILD_LIST_FIRST(&sa->children);
		     !IKEV2_CHILD_LIST_END(c);
		     c = IKEV2_CHILD_LIST_NEXT(c)) {
			if (!c->my_proposal)
				continue;
			for (p = c->my_proposal[1]; p; p = p->next) {
				struct isakmp_pl_p *prop = p->prop;

				if (prop && prop->proto_id == proto &&
				    *(uint32_t *)(prop + 1) == spi)
					return c;
			}
		}
	}
	return NULL;
}

static int
resync_has(const struct sadb_resync_ent *e, size_t n, uint32_t spi,
    int satype)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (e[i].spi == spi && e[i].satype == satype)
			return 1;
	return 0;
}

/*
 * After lost kernel notifications (ENOBUFS) the backend dumped the SAD.
 * Bring every MATURE Child SA in line with it:
 *  - an inbound SA that is gone from the kernel lost its DELSA/hard
 *    EXPIRE with the overflow: treat it as hard-expired (rekey, which
 *    replaces the pair; deleting the missing half is idempotent);
 *  - an inbound SA whose soft lifetime passed with traffic lost its soft
 *    EXPIRE: treat it as soft-expired.
 * ikev2_expire_sa() ignores a child whose rekey is already in progress,
 * so an EXPIRE that did get through is not acted on twice.
 */
void
ikev2_sadb_resync(const struct sadb_resync_ent *ent, size_t n)
{
	struct ikev2_sa *sa, *next_sa;
	struct ikev2_child_sa *c, *next_c;
	struct prop_pair *p;
	time_t now = time(NULL);
	size_t i;
	int missing = 0, soft = 0;

	for (sa = IKEV2_SA_LIST_FIRST(&ikev2_sa_list); sa; sa = next_sa) {
		next_sa = IKEV2_SA_LIST_NEXT(sa);
		for (c = IKEV2_CHILD_LIST_FIRST(&sa->children);
		     !IKEV2_CHILD_LIST_END(c); c = next_c) {
			next_c = IKEV2_CHILD_LIST_NEXT(c);
			if (c->state != IKEV2_CHILD_STATE_MATURE ||
			    !c->my_proposal)
				continue;
			for (p = c->my_proposal[1]; p; p = p->next) {
				struct isakmp_pl_p *prop = p->prop;
				uint32_t spi;
				rc_type st;

				if (!prop)
					continue;
				if (prop->proto_id == IKEV2PROPOSAL_ESP)
					st = RCT_SATYPE_ESP;
				else if (prop->proto_id == IKEV2PROPOSAL_AH)
					st = RCT_SATYPE_AH;
				else
					continue;
				spi = *(uint32_t *)(prop + 1);
				if (!resync_has(ent, n, spi, st)) {
					isakmp_log(sa, 0, 0, 0, PLOG_INTWARN,
					    PLOGLOC,
					    "resync: inbound SA spi=0x%08x is "
					    "gone from the kernel; rekeying "
					    "child\n", ntohl(spi));
					missing++;
					ikev2_expire_sa(c, 2, st, ntohl(spi));
					goto next_child;	/* c may be gone */
				}
				for (i = 0; i < n; i++) {
					if (ent[i].spi != spi ||
					    ent[i].satype != st)
						continue;
					if (ent[i].soft_time &&
					    ent[i].alloc &&
					    ent[i].add_time + ent[i].soft_time
					    <= (uint64_t)now) {
						isakmp_log(sa, 0, 0, 0,
						    PLOG_INFO, PLOGLOC,
						    "resync: spi=0x%08x passed "
						    "its soft lifetime\n",
						    ntohl(spi));
						soft++;
						ikev2_expire_sa(c, 1, st,
						    ntohl(spi));
						goto next_child;
					}
					break;
				}
			}
		next_child:
			;
		}
	}
	plog(PLOG_INFO, PLOGLOC, 0,
	     "resync: %zu kernel SAs, %d child SAs missing, %d soft-expired\n",
	     n, missing, soft);
}

int
ikev2_expired(struct sadb_request *req, struct rcpfk_msg *param)
{
	int satype;
	struct ikev2_child_sa *child_sa;
	struct prop_pair *proposal;

	switch (param->satype) {
	case RCT_SATYPE_ESP:
		satype = IKEV2PROPOSAL_ESP;
		break;
	case RCT_SATYPE_AH:
		satype = IKEV2PROPOSAL_AH;
		break;
	case RCT_SATYPE_IPCOMP:
		goto done;
	default:
		isakmp_log(0, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "unknown satype %d (%s) in sadb_expire callback parameter\n",
			   param->satype, rct2str(param->satype));
		goto done;
	}

	child_sa = (struct ikev2_child_sa *)req->sa;
	assert(child_sa != 0);
	if (child_sa->state != IKEV2_CHILD_STATE_MATURE) {
		TRACE((PLOGLOC, "child_sa %p state %d skipped\n",
		       child_sa, child_sa->state));
		goto done;
	}

	/*
	 * XFRM expire fills sa_dst from the tunnel selector (port 0)
	 * and peers_sa_ipaddr may be a wildcard.  Match by SPI.
	 */
	if (child_sa->my_proposal) {
		for (proposal = child_sa->my_proposal[1];
		     proposal;
		     proposal = proposal->next) {
			struct isakmp_pl_p *prop = proposal->prop;

			if (prop && prop->proto_id == satype &&
			    *(uint32_t *)(prop + 1) == param->spi) {
				ikev2_expire_sa(child_sa, param->expired,
				    param->satype, ntohl(param->spi));
				return TRUE;
			}
		}
	}
	if (child_sa->peer_proposal) {
		for (proposal = child_sa->peer_proposal;
		     proposal;
		     proposal = proposal->next) {
			struct isakmp_pl_p *prop = proposal->prop;

			if (prop && prop->proto_id == satype &&
			    *(uint32_t *)(prop + 1) == param->spi)
				goto found;
		}
	}
	goto done;

	    found:
		for (proposal = child_sa->my_proposal
		    ? child_sa->my_proposal[1] : NULL;
		     proposal;
		     proposal = proposal->next) {
			struct isakmp_pl_p *prop;
			uint32_t spi;

			prop = proposal->prop;
			spi = get_uint32(prop + 1);
			if (prop->proto_id == satype && spi != 0) {
				ikev2_expire_sa(child_sa, param->expired,
				    param->satype, spi);
				return TRUE;
			}
		}

 done:
	return FALSE;
}


/*ARGSUSED*/
static void
ikev2_expire_sa(struct ikev2_child_sa *child_sa, int expire_mode,
		rc_type satype, uint32_t spi)
{
	TRACE((PLOGLOC, "ikev2_expire_sa(%p)\n", child_sa));
	switch (expire_mode) {
	case 1:		/* soft expired */
		if (!child_sa->rekey_inprogress &&
		    ikev2_rekey_deferred(child_sa->rekey_not_before,
			time(NULL))) {
			isakmp_log(child_sa->parent, 0, 0, 0, PLOG_INFO,
			    PLOGLOC, "child_sa %p soft EXPIRE during rekey "
			    "backoff; the backoff timer retries\n", child_sa);
			return;
		}
		if (!child_sa->rekey_inprogress) {
			child_sa->rekey_inprogress = TRUE;
			ikev2_rekey_childsa(child_sa, satype, spi);
		} else {
			TRACE((PLOGLOC, "rekey already in progress\n"));
		}
		return;
	case 2:		/* hard expired */
		if (!child_sa->rekey_inprogress) {
			child_sa->rekey_inprogress = TRUE;
			ikev2_rekey_childsa(child_sa, satype, spi);
		}
		return;
	default:
		plog(PLOG_INTWARN, PLOGLOC, 0,
		     "unexpected %d\n", expire_mode);
		return;
	}
}


static void
ikev2_expire_child(struct ikev2_child_sa *child_sa)
{
	struct ikev2_child_sa	*next_child_sa;

	TRACE((PLOGLOC, "expire child %p (state %d)\n", child_sa,
	       child_sa->state));
	switch (child_sa->state) {
	case IKEV2_CHILD_STATE_MATURE:
		ikev2_child_delete(child_sa);
		break;
	default:
		ikev2_child_state_set(child_sa, IKEV2_CHILD_STATE_EXPIRED);
		break;
	}

	next_child_sa = ikev2_choose_pending_child(child_sa->parent, TRUE);
	if (next_child_sa)
		ikev2_wakeup_child_sa(next_child_sa);
}

/*
 * issue sadb delete request
 */
void
ikev2_delete_sa(struct ikev2_child_sa *child_sa, int protocol_id,
		struct sockaddr *src, struct sockaddr *dst, uint32_t spi)
{
	struct rcpfk_msg param;
	struct rcf_policy *pl;

	memset(&param, 0, sizeof(param));
	switch (protocol_id) {
	case IKEV2PROPOSAL_ESP:
		param.satype = RCT_SATYPE_ESP;
		break;
	case IKEV2PROPOSAL_AH:
		param.satype = RCT_SATYPE_AH;
		break;
	}
	param.sa_src = src;
	param.sa_dst = dst;
	param.spi = htonl(spi);
	param.ul_proto = child_sa->selector->upper_layer_protocol;
	/* A marked SA must be deleted with the same mark/if_id the ADD used, or
	 * the state lookup (mark v = mark & mask, exact-match) misses it (ESRCH
	 * -> the SA never goes away). memset above prevents garbage mark_mask on
	 * the stack from attaching a random mask to DELSA of unmarked SAs. */
	pl = child_sa->selector->pl;
	param.mark = pl->mark;
	param.mark_mask = pl->mark_mask;
	param.if_id = pl->if_id;
	if (!child_sa->sadb_request.method ||
	    !child_sa->sadb_request.method->delete_sa)
		return;
	(void)child_sa->sadb_request.method->delete_sa(&param);
}

void
ikev2_child_delete_outbound(struct ikev2_child_sa *child_sa)
{
	struct prop_pair *proposal;
	struct ikev2_sa *ike_sa;
	struct rcf_policy *policy;
	struct sockaddr *local;
	struct sockaddr *remote;
	struct sockaddr_storage lss, rss;

	ike_sa = child_sa->parent;
	policy = child_sa->selector->pl;
	local = ike_determine_sa_endpoint(&lss,
	    policy->my_sa_ipaddr, ike_sa->local);
	remote = ike_determine_sa_endpoint(&rss,
	    policy->peers_sa_ipaddr, ike_sa->remote);

	for (proposal = child_sa->peer_proposal;
	     proposal;
	     proposal = proposal->next) {
		struct isakmp_pl_p *prop;
		uint32_t outbound_spi;

		prop = proposal->prop;
		outbound_spi = get_uint32(prop + 1);
		ikev2_delete_sa(child_sa, prop->proto_id, local, remote,
				outbound_spi);
		if (child_sa->install_out_src && child_sa->install_out_dst &&
		    (rcs_cmpsa_wop(child_sa->install_out_src, local) != 0 ||
		     rcs_cmpsa_wop(child_sa->install_out_dst, remote) != 0))
			ikev2_delete_sa(child_sa, prop->proto_id,
			    child_sa->install_out_src,
			    child_sa->install_out_dst, outbound_spi);
	}
}

void
ikev2_child_delete_inbound(struct ikev2_child_sa *child_sa)
{
	struct prop_pair *proposal;
	struct ikev2_sa *ike_sa;
	struct rcf_policy *policy;
	struct sockaddr *local;
	struct sockaddr *remote;
	struct sockaddr_storage lss, rss;

	ike_sa = child_sa->parent;
	policy = child_sa->selector->pl;
	local = ike_determine_sa_endpoint(&lss,
	    policy->my_sa_ipaddr, ike_sa->local);
	remote = ike_determine_sa_endpoint(&rss,
	    policy->peers_sa_ipaddr, ike_sa->remote);

	/* delete inbound */
	for (proposal = child_sa->my_proposal[1];
	     proposal;
	     proposal = proposal->next) {
		struct isakmp_pl_p *prop;
		uint32_t inbound_spi;

		assert(proposal->prop != 0);
		prop = proposal->prop;
		inbound_spi = get_uint32(prop + 1);
		if (inbound_spi != 0) {
			ikev2_delete_sa(child_sa, prop->proto_id, remote, local,
					inbound_spi);
			if (child_sa->install_in_src && child_sa->install_in_dst &&
			    (rcs_cmpsa_wop(child_sa->install_in_src, remote) != 0 ||
			     rcs_cmpsa_wop(child_sa->install_in_dst, local) != 0))
				ikev2_delete_sa(child_sa, prop->proto_id,
				    child_sa->install_in_src,
				    child_sa->install_in_dst, inbound_spi);
		}
	}
}

/*
 * delete all ipsec sa of child_sa
 */
void
ikev2_child_delete_ipsecsa(struct ikev2_child_sa *child_sa)
{
	ikev2_child_delete_inbound(child_sa);
	ikev2_child_delete_outbound(child_sa);
}

/*
 * initiate Informational exchange with DELETE payload
 * and set state to EXPIRED when the exchange finishes
 */
static void ikev2_child_delete_callback(enum request_callback action,
					struct ikev2_child_sa *child_sa,
					void *data);

void
ikev2_child_delete(struct ikev2_child_sa *child_sa)
{
	struct ikev2_sa *ike_sa;
	struct ikev2_payloads *payl;
	struct prop_pair *proposal;
	rc_vchar_t *delete_esp = 0;
	rc_vchar_t *delete_ah = 0;
	struct ikev2_child_sa *exch_child_sa;

	TRACE((PLOGLOC, "ikev2_child_delete(%p)\n", child_sa));

	if (child_sa->delete_sent) {
		TRACE((PLOGLOC, "already sent\n"));
		return;
	}

	ike_sa = child_sa->parent;

	payl = racoon_malloc(sizeof(struct ikev2_payloads));
	ikev2_payloads_init(payl);

	for (proposal = child_sa->my_proposal[1];
	     proposal;
	     proposal = proposal->next) {
		struct isakmp_pl_p *prop;

		assert(proposal->prop != 0);
		prop = proposal->prop;
		switch (prop->proto_id) {
		case IKEV2PROPOSAL_ESP:
			if (delete_esp)
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "unexpected\n");
			delete_esp =
				ikev2_delete_payload(IKEV2_DELETE_PROTO_ESP,
						     sizeof(uint32_t), 1,
						     (uint8_t *)(prop + 1));
			if (!delete_esp)
				goto fail_nomem;
			TRACE((PLOGLOC, "delete esp spi=0x%08x\n",
			       get_uint32(prop + 1)));
			break;
		case IKEV2PROPOSAL_AH:
			if (delete_ah)
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "unexpected\n");
			delete_ah = ikev2_delete_payload(IKEV2_DELETE_PROTO_AH,
							 sizeof(uint32_t),
							 1,
							 (uint8_t *)(prop +
								      1));
			if (!delete_ah)
				goto fail_nomem;
			TRACE((PLOGLOC, "delete ah spi=0x%08x\n",
			       get_uint32(prop + 1)));
			break;
		default:
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "unexpected protocol %d\n", prop->proto_id);
			break;
		}
	}

	if (delete_esp) {
		ikev2_payloads_push(payl, IKEV2_PAYLOAD_DELETE,
				    delete_esp, TRUE);
		delete_esp = 0;
	}
	if (delete_ah) {
		ikev2_payloads_push(payl, IKEV2_PAYLOAD_DELETE,
				    delete_ah, TRUE);
		delete_ah = 0;
	}

	child_sa->delete_sent = TRUE;

	exch_child_sa =
	    ikev2_request_initiator_start(ike_sa,
				          ikev2_child_delete_callback,
				          payl);
	if (!exch_child_sa) {
		isakmp_log(ike_sa, 0, 0, 0, PLOG_INTERR, PLOGLOC,
		    "failed starting informational DELETE exchange\n");
		goto done;
	}
	exch_child_sa->deleting_child_id = child_sa->child_id;

	ikev2_child_delete_inbound(child_sa);

      done:
	if (delete_esp)
		rc_vfree(delete_esp);
	if (delete_ah)
		rc_vfree(delete_ah);
	return;

      fail_nomem:
	isakmp_log(0, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC, "memory allocation failure\n");
	goto done;
}

static void
ikev2_child_delete_callback(enum request_callback action,
			    struct ikev2_child_sa *child_sa, void *data)
{
	struct ikev2_child_sa *deleting_child_sa;

	TRACE((PLOGLOC,
	       "ikev2_child_delete_callback(%d, %p, %p)\n", action, child_sa,
	       data));
	switch (action) {
	case REQUEST_CALLBACK_CONTINUE:
		ikev2_informational_initiator_transmit(child_sa->parent,
						       child_sa,
						       (struct ikev2_payloads *)data);
		break;
	case REQUEST_CALLBACK_TRANSMIT_ERROR:
		/* none here */
		break;
	case REQUEST_CALLBACK_RESPONSE:
		ikev2_info_init_delete_recv(child_sa, (rc_vchar_t *)data);
		deleting_child_sa = ikev2_find_child_by_id(child_sa->parent,
							   child_sa->deleting_child_id);
		if (deleting_child_sa)
			ikev2_child_state_set(deleting_child_sa,
					      IKEV2_CHILD_STATE_EXPIRED);
		else
			TRACE((PLOGLOC, "failed finding child_sa to delete\n"));
		break;
	default:
		isakmp_log(child_sa->parent, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "unknown action code %d\n", (int)action);
		break;
	}
}

/*
 * compute KEYMAT
 *
 *	 2.17 Generating Keying Material for CHILD_SAs
 *
 *	      KEYMAT = prf+(SK_d, Ni | Nr)
 *
 *	      KEYMAT = prf+(SK_d, g^ir (new) | Ni | Nr )
 *
 * INPUT:
 *	sa:		sa->sk_d for SK_d
 *		 	sa->n_i, sa->n_r if n_i and n_r are not provided
 *	g_ir:		g^ir if CREATE_CHILD_SA request had KE payload which contains g^i
 *	required_len:	required length of KEYMAT
 *	n_i, n_r:	nonces if this is CREATE_CHILD_SA exchange, NULL if IKE_AUTH exchange
 *
 * OUTPUT:
 *	returns `rc_vchar_t *` which contains KEYMAT octets
 *	returns 0 if memory allocation failed
 *	returns 0 if required_len is too large  (>255*prf_output_len)
 */
static rc_vchar_t *
compute_keymat(struct ikev2_sa *sa,
	       rc_vchar_t *g_ir, size_t required_len, rc_vchar_t *n_i, rc_vchar_t *n_r,
	       rc_vchar_t *addke_sk)
{
	rc_vchar_t *nonces = 0;
	int inputlen;
	uint8_t *p;
	rc_vchar_t *keymat = 0;

	/*
	 * (draft-17)
	 KEYMAT = prf+(SK_d, Ni | Nr)

	 Where Ni and Nr are the Nonces from the IKE_SA_INIT exchange if this
	 request is the first CHILD_SA created or the fresh Ni and Nr from the
	 CREATE_CHILD_SA exchange if this is a subsequent creation.
	 */
	if (!n_i || !n_r) {
		n_i = sa->n_i;
		n_r = sa->n_r;
	}

	/*
	 * For CREATE_CHILD_SA exchanges including an optional Diffie-Hellman
	 * exchange, the keying material is defined as:
	 *
	 * KEYMAT = prf+(SK_d, g^ir (new) | Ni | Nr )
	 *
	 * RFC 9370 s2.2.4: with ADDKE exchanges, the shared secret from
	 * each additional key exchange appends after Nr:
	 *
	 * KEYMAT = prf+(SK_d, SK(0) | Ni | Nr | SK(1) | ... SK(n))
	 *
	 * where SK(0) is g^ir (or nothing when no DH) and SK(1)..SK(n)
	 * are the ADDKE shared secrets, in order of ADDKE Transform Type.
	 */
	inputlen = n_i->l + n_r->l;
	if (g_ir)
		inputlen += g_ir->l;
	if (addke_sk)
		inputlen += addke_sk->l;
	nonces = rc_vmalloc(inputlen);
	if (!nonces)
		goto fail;
	p = (uint8_t *) nonces->v;
	if (g_ir)
		VCONCAT(nonces, p, g_ir);
	VCONCAT(nonces, p, n_i);
	VCONCAT(nonces, p, n_r);
	if (addke_sk)
		VCONCAT(nonces, p, addke_sk);

	keymat = ikev2_prf_plus(sa, sa->sk_d, nonces, required_len);

	/* done: */
      fail:
	if (nonces)
		rc_vfree(nonces);
	return keymat;
}

/*
 * IKEv2 CREATE_CHILD_SA / Child-SA-rekey exchange.
 *
 * Consolidated from ikev2.c (Phase 3 of the modularization).  The explicit
 * CREATE_CHILD_SA initiator and responder paths, the child rekey machinery,
 * and the domain/parse helpers (ikev2_doi-consuming check_spi_size, parse_sa)
 * now live where the Child-SA code already is.  Exports cross-file are the
 * createchild entry points + rekey finalize + the shared poll/parse/noncecmp
 * helpers; the internal struct ikev2_child_init_ctx and the static send-tail /
 * dh-done / rekey-proto helpers stay file-local here.
 */

static unsigned int ikev2_child_rekey_proto(struct ikev2_child_sa *);

/*
 * IKEv2 CREATE_CHILD_SA exchange
 */
struct ikev2_child_init_ctx {
	struct ikev2_sa *ike_sa;
	struct ikev2_child_sa *child_sa;
	int serial;	/* ike_sa->serial_number, for liveness check */
	struct algdef *dhgrpdef;
	struct ikev2_payloads payl;
	int payl_inited;
	rc_vchar_t *sa;
	rc_vchar_t *ts_i;
	rc_vchar_t *ts_r;
	rc_vchar_t *ke;
	int pfs;
};

static void
ikev2_child_init_ctx_free(struct ikev2_child_init_ctx *ctx)
{
	if (ctx->sa)
		rc_vfree(ctx->sa);
	if (ctx->ts_i)
		rc_vfree(ctx->ts_i);
	if (ctx->ts_r)
		rc_vfree(ctx->ts_r);
	if (ctx->ke)
		rc_vfree(ctx->ke);
	if (ctx->payl_inited)
		ikev2_payloads_destroy(&ctx->payl);
	rc_free(ctx);
}

/* builds + transmits the CREATE_CHILD_SA request (IKE thread) */
static void
ikev2_createchild_initiator_send_tail(struct ikev2_child_init_ctx *ctx)
{
	struct ikev2_sa *ike_sa = ctx->ike_sa;
	struct ikev2_child_sa *child_sa = ctx->child_sa;
	rc_vchar_t *pkt = 0;
	struct ikev2payl_ke_h dhgrp_hdr;

	/*
	 * (draft-17)
	 * The initiator sends SA offer(s) in the SA payload, a nonce in the Ni
	 * payload, optionally a Diffie-Hellman value in the KEi payload, and
	 * the proposed traffic selectors in the TSi and TSr payloads. If this
	 * CREATE_CHILD_SA exchange is rekeying an existing SA other than the
	 * IKE_SA, the leading N payload of type REKEY_SA MUST identify the SA
	 * being rekeyed. If this CREATE_CHILD_SA exchange is not rekeying an
	 * existing SA, the N payload MUST be omitted.  If the SA offers include
	 * different Diffie-Hellman groups, KEi MUST be an element of the group
	 * the initiator expects the responder to accept. If it guesses wrong,
	 * the CREATE_CHILD_SA exchange will fail and it will have to retry with
	 * a different KEi.
	 */

	if (ctx->pfs) {
		dhgrp_hdr.dh_group_id = htons(ctx->dhgrpdef->transform_id);
		dhgrp_hdr.reserved = 0;
		ctx->ke = rc_vprepend(child_sa->dhpub, &dhgrp_hdr,
		    sizeof(dhgrp_hdr));
		if (!ctx->ke)
			goto fail;
	}

	/*
	 * [N(REKEY_SA)]
	 */
	if (child_sa->preceding_satype != 0) {
		uint32_t spi;

		put_uint32(&spi, child_sa->preceding_spi);
		ikev2_payloads_push(&ctx->payl, IKEV2_PAYLOAD_NOTIFY,
				    ikev2_notify_payload((child_sa->preceding_satype == RCT_SATYPE_ESP ?
							  IKEV2_NOTIFY_PROTO_ESP :
							  IKEV2_NOTIFY_PROTO_AH),
							 (uint8_t *)&spi,
							 sizeof(uint32_t),
							 IKEV2_REKEY_SA, 0, 0),
				    TRUE);
	}

#ifdef notyet
	/*
	 * [N(IPCOMP_SUPPORTED...)]
	 */
#endif

	/*
	 * [N(USE_TRANSPORT_MODE)]
	 */
	if (ike_ipsec_mode(child_sa->selector->pl) == RCT_IPSM_TRANSPORT) {
		ikev2_payloads_push(&ctx->payl, IKEV2_PAYLOAD_NOTIFY,
				    ikev2_notify_payload(IKEV2_NOTIFY_PROTO_NONE,
							 0, 0,
							 IKEV2_USE_TRANSPORT_MODE,
							 0, 0),
				    TRUE);
	}

	/*
	 * N(ESP_TFC_PADDING_NOT_SUPPORTED)
	 */
	if (ikev2_esp_tfc_padding_not_supported) {
		ikev2_payloads_push(&ctx->payl, IKEV2_PAYLOAD_NOTIFY,
				    ikev2_notify_payload(IKEV2_NOTIFY_PROTO_NONE,
							 0, 0,
							 IKEV2_ESP_TFC_PADDING_NOT_SUPPORTED,
							 0, 0),
				    TRUE);
	}

#ifdef notyet
	/*
	 * [N(NON_FIRST_FRAGMENTS_ALSO)]
	 */
#endif

	/*
	 * SA, Ni, [KEi], TSi, TSr
	 */
	ikev2_payloads_push(&ctx->payl, IKEV2_PAYLOAD_SA, ctx->sa, FALSE);
	ctx->sa = NULL;
	ikev2_payloads_push(&ctx->payl, IKEV2_PAYLOAD_NONCE,
			    child_sa->n_i, FALSE);
	/* if the SA offers include different  Diffie-Hellman groups */
	if (ctx->ke)
		ikev2_payloads_push(&ctx->payl, IKEV2_PAYLOAD_KE, ctx->ke, FALSE);
	ikev2_payloads_push(&ctx->payl, IKEV2_PAYLOAD_TS_I, ctx->ts_i, FALSE);
	ctx->ts_i = NULL;
	ikev2_payloads_push(&ctx->payl, IKEV2_PAYLOAD_TS_R, ctx->ts_r, FALSE);
	ctx->ts_r = NULL;

	{
		int t_i;
		for (t_i = 0; t_i < ctx->payl.num; t_i++) {
			rc_vchar_t *d = ctx->payl.payloads[t_i].data;
			isakmp_log(ike_sa, 0, 0, 0,
			    PLOG_DEBUG, PLOGLOC,
			    "REKEY_REQ payl[%d] type=%d len=%zu\n",
			    t_i, ctx->payl.payloads[t_i].type,
			    d ? d->l : 0);
			if (d && ctx->payl.payloads[t_i].type ==
			    IKEV2_PAYLOAD_SA) {
				/* dump proposal headers: each is
				 * isakmp_pl_p (8B) + spi (4B); the
				 * header length field covers proposal
				 * + spi only, transforms follow */
				size_t off = 0;
				while (off + 12 <= d->l) {
					uint8_t *p = d->v + off;
					uint16_t phdrlen =
					    get_uint16(p + 2);
					isakmp_log(ike_sa, 0, 0, 0,
					    PLOG_DEBUG, PLOGLOC,
					    "REKEY_REQ SA prop#%u type=%u proto=%u "
					    "spi=0x%08x hdrlen=%u\n",
					    p[4], p[5], p[6],
					    get_uint32(p + 8), phdrlen);
					off += 12;
				}
			}
		}
	}

	pkt = ikev2_packet_construct(IKEV2EXCH_CREATE_CHILD_SA,
				     ike_sa->is_initiator ? IKEV2FLAG_INITIATOR : 0,
				     child_sa->message_id, ike_sa, &ctx->payl);
	if (!pkt)
		goto fail;

	if (ikev2_transmit(ike_sa, pkt) != 0)
		goto fail;
	pkt = 0;

	ikev2_child_state_set(child_sa, IKEV2_CHILD_STATE_WAIT_RESPONSE);

	if (pkt)
		rc_vfree(pkt);
	ikev2_child_init_ctx_free(ctx);
	return;

fail:
	if (pkt)
		rc_vfree(pkt);
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC,
		   "failed sending CREATE_CHILD_SA request for internal error\n");
	ikev2_child_abort(child_sa, ECONNREFUSED);	/* ??? */
	ikev2_child_init_ctx_free(ctx);
}

static void
ikev2_createchild_initiator_dh_done(int rc, void *arg)
{
	struct ikev2_child_init_ctx *ctx = arg;
	struct ikev2_sa *ike_sa;
	struct ikev2_child_sa *child_sa;

	/*
	 * Validate liveness before touching anything: the worker wrote
	 * child_sa->dhpub/dhpriv while ike_sa was pinned (periodic task
	 * skips pending SAs and their children).  Confirm the SA is a
	 * live list member, release its pin either way, then confirm
	 * the child is still a member.
	 */
	ike_sa = ikev2_find_sa_by_serial(ctx->serial);
	if (ike_sa == NULL || ike_sa != ctx->ike_sa) {
		ikev2_child_init_ctx_free(ctx);
		return;
	}
	ike_sa->crypto_pending = 0;
	child_sa = ctx->child_sa;
	if (!ikev2_child_sa_is_member(ike_sa, child_sa)) {
		ikev2_child_init_ctx_free(ctx);
		return;
	}
	if (ike_sa->state == IKEV2_STATE_DYING ||
	    ike_sa->state == IKEV2_STATE_DEAD ||
	    child_sa->state == IKEV2_CHILD_STATE_EXPIRED) {
		ikev2_child_init_ctx_free(ctx);
		return;
	}
	if (rc != 0) {
		TRACE((PLOGLOC, "failed generating DH values\n"));
		ikev2_child_abort(child_sa, ECONNREFUSED);	/* ??? */
		ikev2_child_init_ctx_free(ctx);
		return;
	}
	ikev2_createchild_initiator_send_tail(ctx);
}

int
ikev2_createchild_initiator_send(struct ikev2_sa *ike_sa,
				 struct ikev2_child_sa *child_sa)
{
	rc_vchar_t *sa = 0;
	rc_vchar_t *ts_i = 0;
	rc_vchar_t *ts_r = 0;
	struct ikev2_payloads payl;
	size_t nonce_size;
	struct ikev2_child_init_ctx *ctx;
	int pfs;

	/*assert(child_sa->message_id == 0); */
	ikev2_payloads_init(&payl);
	child_sa->message_id = ikev2_request_id(ike_sa);

	/*
	 * HDR, SK {[N(REKEY_SA)],
	 *          [N(IPCOMP_SUPPORTED)+],
	 *          [N(USE_TRANSPORT_MODE)],
	 *          [N(ESP_TFC_PADDING_NOT_SUPPORTED)],
	 *          [N(NON_FIRST_FRAGMENTS_ALSO)],
	 *          SA, Ni, [KEi], TSi, TSr}
	 */

	sa = ikev2_construct_sa(child_sa);
	if (!sa)
		goto fail;

	ts_i = ikev2_construct_ts_i(child_sa);
	ts_r = ikev2_construct_ts_r(child_sa);
	if (!ts_i || !ts_r)
		goto fail;

	ikev2_create_config_request(child_sa);

	if (!child_sa->n_i) {
		nonce_size = ikev2_nonce_size(ike_sa->rmconf);
		child_sa->n_i = random_bytes(nonce_size);
		if (!child_sa->n_i)
			goto fail;
	}

	/*
	 * Offer KEi only when the proposal actually contains a DH
	 * transform.  Earlier code forced pfs=1 unconditionally
	 * ("Apple requires it") and sent a KEi payload even when the
	 * offered suite had no DH transform -- a peer (iOS) then
	 * correctly accepted the rekey PFS-less (no KEr in the
	 * response; RFC 7296 2.18) while our response parser
	 * required KEr because dhpriv was set, aborted the child,
	 * and iOS deleted the IKE_SA.  If the proposal has no DH
	 * transform, send no KEi and expect none back.
	 */
	pfs = (ikev2_child_dhdef(child_sa->my_proposal[1], NULL) != NULL);

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		goto fail;
	ctx->ike_sa = ike_sa;
	ctx->child_sa = child_sa;
	ctx->serial = ike_sa->serial_number;
	ctx->sa = sa;
	sa = NULL;
	ctx->ts_i = ts_i;
	ts_i = NULL;
	ctx->ts_r = ts_r;
	ts_r = NULL;
	ctx->payl = payl;
	ctx->payl_inited = 1;
	ctx->pfs = pfs;

	if (pfs) {
		struct algdef *dhgrpdef;

		if (child_sa->dhgrp)
			dhgrpdef = child_sa->dhgrp;
		else if (ike_sa->negotiated_sa)
			dhgrpdef = ike_sa->negotiated_sa->dhdef;
		else
			dhgrpdef = NULL;
		if (!dhgrpdef) {
			ctx->payl_inited = 0;	/* fail: destroys payl once */
			ikev2_child_init_ctx_free(ctx);
			goto fail;
		}
		ctx->dhgrpdef = dhgrpdef;

		/*
		 * Remember the group we sent KEi in, so the KEr check in
		 * ikev2_createchild_initiator_recv() compares against it
		 * instead of the group of the KEr payload itself (which
		 * would accept any mismatch silently).
		 */
		child_sa->dhgrp = dhgrpdef;

		ike_sa->crypto_pending = 1;
		if (oakley_dh_generate_submit(
		    (struct dhgroup *)dhgrpdef->definition,
		    &child_sa->dhpub, &child_sa->dhpriv,
		    ikev2_createchild_initiator_dh_done, ctx) != 0) {
			ike_sa->crypto_pending = 0;
			TRACE((PLOGLOC, "failed dh submit\n"));
			ctx->payl_inited = 0;	/* fail: destroys payl once */
			ikev2_child_init_ctx_free(ctx);
			goto fail;
		}
		return 0;	/* resumed in ikev2_createchild_initiator_dh_done */
	}

	ikev2_createchild_initiator_send_tail(ctx);
	return 0;

fail:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC,
		   "failed sending CREATE_CHILD_SA request for internal error\n");
	ikev2_child_abort(child_sa, ECONNREFUSED);	/* ??? */
	if (sa)
		rc_vfree(sa);
	if (ts_i)
		rc_vfree(ts_i);
	if (ts_r)
		rc_vfree(ts_r);
	ikev2_payloads_destroy(&payl);
	return -1;
}

void
ikev2_createchild_responder_recv(struct ikev2_sa *ike_sa, rc_vchar_t *msg,
				 struct sockaddr *remote,
				 struct sockaddr *local)
{
	struct ikev2_header *ikehdr;
	int type;
	struct ikev2_payload_header *p;
	struct ikev2_payload_header *nonce = 0;
	struct ikev2_payload_header *sa = 0;
	struct ikev2payl_ke *ke = 0;
	struct ikev2_payload_header *ts_i = 0;
	struct ikev2_payload_header *ts_r = 0;
	struct ikev2_payload_header *cfg = 0;
	rc_vchar_t *g_i = 0;
	rc_vchar_t *n_i = 0;
	int rekey_proto = 0;
	uint32_t rekey_spi = 0;
	struct ikev2_child_param child_param;
	struct ikev2_child_sa *old_child_sa = 0;
	unsigned int peer_grp = 0;	/* DH group of the KEi payload */
	uint32_t message_id;
	int err;

	ikev2_child_param_init(&child_param);

	/*
	 * expect
	 * HDR, SK {SA, Ni, [KEi], TSi, TSr}
	 *
	 * or (rekey IKE_SA)
	 * HDR, SK {SA(proposal proto=IKE), Ni, KEi}
	 *
	 * or (rekey CHILD_SA)
	 * HDR, SK {N(REKEY_SA), SA, Ni, [KEi]}
	 *
	 #ifdef notyet
	 * or
	 HDR, SK {IDi, [CERT,] [CERTREQ,]
	 [IDr,] AUTH, CP(CFG_REQUEST),
	 SAi2, TSi, TSr}
	 #endif
	 */
	ikehdr = (struct ikev2_header *)msg->v;
	message_id = get_uint32(&ikehdr->message_id);
	ikev2_update_message_id(ike_sa, message_id, FALSE);

	p = (struct ikev2_payload_header *)(ikehdr + 1);
	for (type = ikehdr->next_payload;
	     type != IKEV2_NO_NEXT_PAYLOAD;
	     POINT_NEXT_PAYLOAD(p, type)) {
		switch (type) {
		case IKEV2_PAYLOAD_ENCRYPTED:
			break;
		case IKEV2_PAYLOAD_NONCE:
			if (nonce)
				goto duplicate;
			nonce = p;
			break;
		case IKEV2_PAYLOAD_SA:
			if (sa)
				goto duplicate;
			sa = p;
			break;
		case IKEV2_PAYLOAD_KE:
			if (ke)
				goto duplicate;
			ke = (struct ikev2payl_ke *)p;
			break;
		case IKEV2_PAYLOAD_TS_I:
			if (ts_i)
				goto duplicate;
			ts_i = p;
			break;
		case IKEV2_PAYLOAD_TS_R:
			if (ts_r)
				goto duplicate;
			ts_r = p;
			break;
		case IKEV2_PAYLOAD_NOTIFY:
			if (createchild_resp_recv_notify
			    (ike_sa, msg, remote, local, p, &child_param,
			     &rekey_proto, &rekey_spi)) {
				goto done;
			}
			break;
		case IKEV2_PAYLOAD_VENDOR_ID:
			/* A Vendor ID payload may be sent as part of any message. */
			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_PROTOWARN, PLOGLOC,
				   "vendor id payload ignored\n");
			++isakmpstat.payload_ignored;
			break;
		case IKEV2_PAYLOAD_CONFIG:
			cfg = p;
			break;
		default:
			if (payload_is_critical(p)
			    || ikev2_payload_type_is_critical(type)) {
				isakmp_log(ike_sa, local, remote, msg,
					   PLOG_PROTOERR, PLOGLOC,
					   "unexpected critical payload (type %d)\n",
					   type);
				++isakmpstat.unexpected_payload;
				goto unsupported_critical_payload;
			}
			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_PROTOWARN, PLOGLOC,
				   "unexpected noncritical payload (type %d) ignored\n",
				   type);
			++isakmpstat.payload_ignored;
			break;
		}
	}

	if (ike_sa->mobike_update) {
		ike_sa->mobike_update = 0;
		ikev2_mobike_apply(ike_sa, remote, local);
	}

	{
		/* diagnostic: log the exact rekey request signature.
		 * peer_grp is only assigned below (in the `ke` block),
		 * so read the KEi group straight from the payload —
		 * printing the local here always shows 0 and has misled
		 * every reader into thinking iOS sent no KEi. */
		struct ikev2proposal *pr = 0;
		if (sa && get_payload_data_length(sa) > sizeof(struct ikev2proposal))
			pr = (struct ikev2proposal *)(((struct ikev2payl_sa *)sa) + 1);
		isakmp_log(ike_sa, local, remote, msg, PLOG_INFO, PLOGLOC,
		   "CREATE_CHILD_SA request: msgid=%u proto=%s rekey_proto=%d rekey_spi=0x%x KEi_grp=%u ts_i=%c ts_r=%c nonce=%c\n",
		   message_id,
		   (pr && pr->protocol_id == IKEV2PROPOSAL_IKE) ? "IKE" :
		   (pr && pr->protocol_id == IKEV2PROPOSAL_ESP) ? "ESP" : "?",
		   rekey_proto, rekey_spi,
		   ke ? get_uint16(&ke->ke_h.dh_group_id) : 0,
		   ts_i ? 'Y' : 'n', ts_r ? 'Y' : 'n', nonce ? 'Y' : 'n');
	}

	if (sa) {
		/* Request-side mirror of the response sa_hex diagnostic:
		 * the peer's exact proposal, so the next teardown can be
		 * diffed request vs response without reconstructing it
		 * from the pcap.  Sized generously: a multi-round ADDKE
		 * proposal carries one transform per ADDKE type (6..12),
		 * up to 7 additional transforms on top of the ESP core,
		 * which can exceed 80 wire bytes. */
		char hx[512];
		size_t hlen = get_payload_data_length(sa);
		size_t hl = hlen < sizeof(hx) / 2 ? hlen : sizeof(hx) / 2;
		size_t i;
		const u_char *dp = (const u_char *)(sa + 1);
		for (i = 0; i < hl && i * 2 + 2 < sizeof(hx); i++)
			snprintf(&hx[i * 2], 3, "%02x", dp[i]);
		hx[i * 2] = '\0';
		isakmp_log(ike_sa, local, remote, msg, PLOG_INFO, PLOGLOC,
			   "CREATE_CHILD_SA request SA_hex=%s\n", hx);
	}

	/* RFC 7296 1.3: every CREATE_CHILD_SA request carries SA and Ni;
	 * sa is dereferenced unconditionally below. */
	if (!sa || !nonce)
		goto malformed_message;

	/* check if rekeying IKE_SA */
	if (get_payload_data_length(sa) > sizeof(struct ikev2proposal) &&
	    ((struct ikev2proposal *)(((struct ikev2payl_sa *)sa) + 1))->protocol_id == IKEV2PROPOSAL_IKE) {
		isakmp_log(ike_sa, local, remote, msg, PLOG_INFO, PLOGLOC,
			   "received IKE_SA rekey request\n");
		if (!(sa && nonce && ke && !(ts_i || ts_r)))
			goto malformed_message;

		ikev2_rekey_ikesa_responder(msg, remote, local, ike_sa,
					    sa, ke, nonce);
		goto done;
	}

	/* otherwise, create or rekey child_sa */
	if (!(sa && nonce && ts_i && ts_r))
		goto malformed_message;

	if (ike_sa->state == IKEV2_STATE_DYING) {
		TRACE((PLOGLOC, "ike_sa expired already\n"));
		(void)ikev2_respond_error(ike_sa, msg, remote, local,
					  0, 0, 0,
					  IKEV2_NO_ADDITIONAL_SAS,
					  0, 0);
		goto done;
	}

	if (rekey_proto != 0) {
		/* rekey child_sa */

		/* (draft-eronen-ipsec-ikev2-clarifications-05.txt)
		 * NEW-1.3.3 Rekeying CHILD_SAs with the CREATE_CHILD_SA Exchange
		 *
		 * The CREATE_CHILD_SA request for rekeying a CHILD_SA is:
		 *
		 * Initiator                                 Responder
		 * -----------                               -----------
		 * HDR, SK {N, SA, Ni, [KEi],
		 * TSi, TSr}             -->
		 *
		 * The initiator sends SA offer(s) in the SA payload, a nonce in
		 * the Ni payload, optionally a Diffie-Hellman value in the KEi
		 * payload, and the proposed traffic selectors for the proposed
		 * CHILD_SA in the TSi and TSr payloads. When rekeying an existing
		 * CHILD_SA, the leading N payload of type REKEY_SA MUST be
		 * included and MUST give the SPI (as they would be expected in
		 * the headers of inbound packets) of the SAs being rekeyed.
		 *
		 * The CREATE_CHILD_SA response for rekeying a CHILD_SA is:
		 *
		 * <--    HDR, SK {SA, Nr, [KEr],
		 * TSi, TSr}
		 *
		 * The responder replies (using the same Message ID to respond)
		 * with the accepted offer in an SA payload, and a Diffie-Hellman
		 * value in the KEr payload if KEi was included in the request and
		 * the selected cryptographic suite includes that group.
		 *
		 * The traffic selectors for traffic to be sent on that SA are
		 * specified in the TS payloads in the response, which may be a
		 * subset of what the initiator of the CHILD_SA proposed.
		 */

		/* (draft-eronen-ipsec-ikev2-clarifications-05.txt)
		 * 5.4  SPI when rekeying a CHILD_SA
		 *
		 * Section 3.10.1 says that in REKEY_SA notifications, "The SPI field
		 * identifies the SA being rekeyed."
		 *
		 * Since CHILD_SAs always exist in pairs, there are two different SPIs.
		 * The SPI placed in the REKEY_SA notification is the SPI the exchange
		 * initiator would expect in inbound ESP or AH packets (just as in
		 * Delete payloads).
		 */

		old_child_sa =
			ikev2_find_child_sa_by_spi(ike_sa, rekey_proto,
						   rekey_spi, PEER);
		if (!old_child_sa) {
			uint8_t spi_buf[sizeof(uint32_t)];

			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_PROTOWARN, PLOGLOC,
				   "can't find corresponding child_sa for peer specified proto %d (%s) spi 0x%x\n",
				   rekey_proto,
				   (rekey_proto == IKEV2_NOTIFY_PROTO_AH ? "AH" :
				    rekey_proto == IKEV2_NOTIFY_PROTO_ESP ? "ESP" :
				    "(unknown)"),
				   rekey_spi);
			/* RFC 7296 s1.4 / s3.10.1: a CREATE_CHILD_SA request that
			 * rekeys a CHILD_SA we no longer hold MUST be answered
			 * with CHILD_SA_NOT_FOUND, echoing the protocol and the
			 * SPI the peer named.  Without it a stale or racing peer
			 * keeps the old SA around and we gain a phantom SA. */
			put_uint32(spi_buf, rekey_spi);
			(void)ikev2_respond_error(ike_sa, msg, remote, local,
						   rekey_proto, spi_buf,
						   (int)sizeof(spi_buf),
						   IKEV2_CHILD_SA_NOT_FOUND, 0, 0);
			goto done;
		} else {
			/*
			 * RFC 9370 s2.2.4: if WE already rekeyed this
			 * child (CREATE_CHILD_SA completed) and our
			 * IKE_FOLLOWUP_KE series is still in progress,
			 * a concurrent peer rekey of the same SA must be
			 * answered with TEMPORARY_FAILURE (MUST).
			 */
			struct ikev2_child_sa *pending;

			for (pending = IKEV2_CHILD_LIST_FIRST(&ike_sa->children);
			     !IKEV2_CHILD_LIST_END(pending);
			     pending = IKEV2_CHILD_LIST_NEXT(pending)) {
#ifdef WITH_ADDKE
				{
					unsigned int rekey_proto;

					if (!pending->is_initiator ||
					    !pending->addke_pending)
						continue;
					/* RFC 9370 s2.2.4 MUST: if WE already
					 * rekeyed this child and our
					 * IKE_FOLLOWUP_KE series is still in
					 * progress, a concurrent peer rekey of
					 * the same SA must be answered
					 * TEMPORARY_FAILURE.  preceding_spi is
					 * OUR (MINE) inbound SPI; compare it in
					 * the same namespace by re-locking up
					 * the SA it replaces and testing it IS
					 * the child the peer rekey matched. */
					rekey_proto =
					    ikev2_child_rekey_proto(pending);
					if (rekey_proto != 0 &&
					    ikev2_find_child_sa_by_spi(ike_sa,
						rekey_proto,
						pending->preceding_spi,
						MINE) == old_child_sa) {
						isakmp_log(ike_sa, local, remote, msg,
						    PLOG_PROTOWARN, PLOGLOC,
						    "rekey collision: our ADDKE "
						    "rekey followup in progress for "
						    "spi 0x%x; TEMPORARY_FAILURE\n",
						    rekey_spi);
						(void)ikev2_respond_error(
						    ike_sa, msg, remote, local,
						    0, 0, 0,
						    IKEV2_TEMPORARY_FAILURE, 0, 0);
						goto done;
					}
				}
#endif
			}
			TRACE((PLOGLOC, "rekey request for child_sa %p\n",
			       old_child_sa));
			if (old_child_sa->rekey_inprogress) {
				TRACE((PLOGLOC, "rekey in progress already\n"));
				old_child_sa->rekey_duplicate = TRUE;
				old_child_sa->rekey_duplicate_message_id = message_id;
			}
			old_child_sa->rekey_inprogress = TRUE;
		}
	}

	if (ke) {
		struct algdef *dhdef;
		unsigned int dhlen;

		peer_grp = get_uint16(&ke->ke_h.dh_group_id);
		dhdef = ikev2_dhinfo(peer_grp);
		if (!dhdef) {
			/* Unsupported KEi group.  RFC 7296 3.3.2:
			 * tell the peer which group we would accept. */
			uint16_t code = 0;
			struct algdef *pref =
			    ike_sa->negotiated_sa ? ike_sa->negotiated_sa->dhdef : 0;

			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_PROTOERR, PLOGLOC,
				   "KEi group %d not supported\n", peer_grp);
			++isakmpstat.invalid_ke_payload;
			if (pref)
				code = htons(pref->transform_id);
			(void)ikev2_respond_error(ike_sa, msg, remote, local,
						  0, 0, 0,
						  IKEV2_INVALID_KE_PAYLOAD,
						  &code, sizeof(code));
			goto done;
		}

		dhlen = get_payload_length(&ke->header) -
			sizeof(struct ikev2payl_ke);
		if (dhlen != dh_value_len((struct dhgroup *)dhdef->definition)) {
			/* send repsonse INVALID_SYNTAX */
			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_INTERR, PLOGLOC,
				   "invalid KE payload (data length %u != %zu)\n",
				   dhlen,
				   dh_value_len((struct dhgroup *)dhdef->definition));
			goto respond_invalid_syntax;
		}

		g_i = rc_vnew((uint8_t *)(ke + 1), dhlen);
	} else if (ikev2_need_pfs(ike_sa->rmconf) == RCT_BOOL_ON) {
		isakmp_log(ike_sa, local, remote, msg,
			   PLOG_PROTOERR, PLOGLOC,
			   "PFS required but CREATE_CHILD_SA lacks KE payload\n");
		goto respond_invalid_syntax;
	}
	/* no KEi and PFS not required: KEYMAT = prf+(SK_d, Ni|Nr)
	 * (RFC 7296 2.17, 2.18) — dhdef binding is skipped below. */

	if (! old_child_sa &&
	    ikev2_config_required(ike_sa->rmconf) == RCT_BOOL_ON &&
	    !ike_sa->childless_established && !cfg) {
		isakmp_log(ike_sa, local, remote, msg,
			   PLOG_PROTOERR, PLOGLOC,
			   "peer message lacks required Configuration payload\n");
		++isakmpstat.malformed_message;
		err = IKEV2_FAILED_CP_REQUIRED;
		goto fail;
	}
	if (old_child_sa && cfg) {
		/*
		 * I'm assuming that the allocated addresses are
		 * automatically inherited to the new child_sa.
		 */
		isakmp_log(ike_sa, local, remote, msg,
			   PLOG_PROTOWARN, PLOGLOC,
			   "rekey CHILD_SA request with Config payload is unsupported, ignoring Config payload\n");
		cfg = 0;
	}

	n_i = isakmp_p2v((struct isakmp_gen *)nonce);
	if (!n_i)
		goto fail_nomem;

	/* responder-rekey diagnostic: dump the raw request nonce bytes
	 * so the exact Ni fed into KEYMAT (RFC 7296 2.17) is on record
	 * next to the CHILD keymat nonces fingerprint in
	 * ikev2_add_ipsec_sa.  A parse/length bug here would silently
	 * diverge KEYMAT from what iOS derives while every internal
	 * consistency check (DH recheck, nonce freshness) still
	 * passes -- matching the observed AUTH-child-works /
	 * every-rekey-fails signature. */
	if (n_i) {
		unsigned char hex[128];
		size_t i, off, n = n_i->l < 48 ? n_i->l : 48;
		for (i = 0, off = 0; i < n && off + 3 < sizeof(hex); i++) {
			snprintf((char *)&hex[off], 4, "%02x ",
			    ((u_char *)n_i->v)[i]);
			off += 3;
		}
		hex[off] = '\0';
		isakmp_log(ike_sa, local, remote, msg,
			   PLOG_DEBUG, PLOGLOC,
			   "CREATE_CHILD_SA request Ni len=%zu hex=%s\n",
			   n_i->l, hex);
	}

	/* responder-rekey diagnostic: dump the REQUEST's traffic
	 * selectors (SK-decrypted here) so a response TS mismatch is
	 * visible.  iOS rekeys with the selectors of the old child;
	 * if what we echo (lease/MY_NET) differs from what iOS asked
	 * for, iOS drops the new SA and deletes the IKE_SA. */
	if (ts_i && ts_r) {
		struct ikev2_payload_header *ph;
		uint8_t *p;
		unsigned char hex[128];
		size_t i, off, n;

		ph = (struct ikev2_payload_header *)ts_i;
		n = get_payload_length(ph);
		if (n > 64)
			n = 64;
		for (i = 0, off = 0, p = (uint8_t *)ph; i < n; i++) {
			if (off + 3 >= sizeof(hex))
				break;
			snprintf((char *)&hex[off], 4, "%02x ", p[i]);
			off += 3;
		}
		hex[off] = '\0';
		isakmp_log(ike_sa, local, remote, msg,
			   PLOG_DEBUG, PLOGLOC,
			   "CREATE_CHILD_SA request TSi hex=%s\n", hex);
		ph = (struct ikev2_payload_header *)ts_r;
		n = get_payload_length(ph);
		if (n > 64)
			n = 64;
		for (i = 0, off = 0, p = (uint8_t *)ph; i < n; i++) {
			if (off + 3 >= sizeof(hex))
				break;
			snprintf((char *)&hex[off], 4, "%02x ", p[i]);
			off += 3;
		}
		hex[off] = '\0';
		isakmp_log(ike_sa, local, remote, msg,
			   PLOG_DEBUG, PLOGLOC,
			   "CREATE_CHILD_SA request TSr hex=%s\n", hex);
	}

	/* responder-rekey diagnostic: dump the REQUEST's KEi bytes.
	 * g^ir is the one keymat input exclusive to rekeys; the AUTH
	 * child (which works) derives without it.  If iOS's KEi is not
	 * a valid P-256 point (or our g_ir does not match it), the
	 * derived ESP keys diverge -- iOS sends ESP that our kernel
	 * drops (observed: pcap shows ESP arriving on the new SPI,
	 * xfrm seq stays 0x0) and the data plane dies silently. */
	if (g_i) {
		unsigned char hex[256];
		size_t i, off;
		for (i = 0, off = 0; i < g_i->l && off + 3 < sizeof(hex); i++) {
			snprintf((char *)&hex[off], 4, "%02x ",
			    ((u_char *)g_i->v)[i]);
			off += 3;
		}
		hex[off] = '\0';
		isakmp_log(ike_sa, local, remote, msg,
			   PLOG_DEBUG, PLOGLOC,
			   "CREATE_CHILD_SA request KEi len=%zu hex=%s\n",
			   g_i->l, hex);
	}

	err = ikev2_create_child_responder(ike_sa, local, remote, message_id,
					   sa, ts_i, ts_r, cfg, g_i, n_i,
					   &child_param, TRUE,
					   peer_grp, old_child_sa);
	if (err) {
		/* ikev2_create_child_responder() increments isakmpstat */
		goto fail;
	}

	/*
	 * The new child_sa created by ikev2_create_child_responder()  must
	 * have its state set to GETSPI.  When the state transits to
	 * GETSPI_DONE, create_child_responder_send() gets called.
	 */

      done:
	if (g_i)
		rc_vfree(g_i);
	ikev2_child_param_destroy(&child_param);
	return;

      fail:
	if (err <= 0)
		err = IKEV2_INVALID_SYNTAX;
	/*
	 * The peer's rekey request failed — clear rekey_inprogress on
	 * the old child_sa (set in the REKEY_SA handling above), or it
	 * would never be rekeyed again (and its expire timer rescue
	 * paths all skip while the flag is stuck).
	 */
	if (old_child_sa && old_child_sa->rekey_inprogress) {
		old_child_sa->rekey_inprogress = FALSE;
		old_child_sa->rekey_duplicate = FALSE;
		ikev2_child_arm_expire(old_child_sa, 30);
	}
	if (err == IKEV2_INVALID_KE_PAYLOAD) {
		/*
		 * RFC 7296 §3.14.2: INVALID_KE_PAYLOAD carries the DH
		 * group we would accept in the Notify data.
		 */
		uint16_t code = htons((uint16_t)child_param.notify_code);
		(void)ikev2_respond_error(ike_sa, msg, remote, local,
					  0, 0, 0, err, &code, sizeof(code));
	} else if (err == IKEV2_INTERNAL_ADDRESS_FAILURE) {
		/* RFC 8983 s5.5: on an address-assignment failure, still tell
		 * a dual-stack initiator which family IS supported (IP_ALLOWED)
		 * so it can retry the other AF, alongside the error. */
		(void)ikev2_respond_error_ip_allowed(ike_sa, msg, remote,
						      local, err);
	} else
		(void)ikev2_respond_error(ike_sa, msg, remote, local,
					  0, 0, 0, err, 0, 0);
	goto done;

      fail_nomem:
	isakmp_log(ike_sa, local, remote, msg,
		   PLOG_INTERR, PLOGLOC, "failed allocating memory\n");
	++isakmpstat.fail_process_packet;
	goto done;

      duplicate:
	isakmp_log(ike_sa, local, remote, msg,
		   PLOG_PROTOERR, PLOGLOC,
		   "unnecessary duplicated payload (type %d)\n", type);
	++isakmpstat.duplicate_payload;

      respond_invalid_syntax:
	(void)ikev2_respond_error(ike_sa, msg, remote, local,
				  0, 0, 0, IKEV2_INVALID_SYNTAX, 0, 0);
	goto done;

      malformed_message:
	isakmp_log(ike_sa, local, remote, msg,
		   PLOG_PROTOERR, PLOGLOC, "malforomed message\n");
	++isakmpstat.malformed_message;
	goto respond_invalid_syntax;

      unsupported_critical_payload:
	{
		uint8_t	code;

		code = type;
		(void)ikev2_respond_error(ike_sa, msg, remote, local,
					  0, 0, 0,
					  IKEV2_UNSUPPORTED_CRITICAL_PAYLOAD,
					  &code, sizeof(code));
	}
	goto done;
}

int
ikev2_push_natd_report(struct ikev2_sa *ike_sa, struct ikev2_payloads *payl)
{
	rc_vchar_t *n;
	int ret = -1;

	if (!ike_sa->natd_report)
		return 0;
	/*
	 * RFC 4555 §3.8: the initiator treats our NAT_DETECTION
	 * digests as a BINDING REPORT and compares the received
	 * DESTINATION_IP with the value from the previous response
	 * (INIT or last UPDATE_SA_ADDRESSES).  The check is a
	 * stability check on what we report we see - not a value
	 * equality check against the peer's own computation, and
	 * certainly not an echo of the peer's digests.
	 *
	 * Replay the digests we sent in the INIT reply unchanged,
	 * so a session that has not re-bound reports the same
	 * binding forever.  Recomputing per packet drifts when the
	 * NAT-T ports float 500->4500 (every probe then looks like
	 * a binding change); echoing the peer's own digests fails
	 * the same comparison, since the peer validates against OUR
	 * INIT values, not its own computation.  Honest change
	 * detection lives on the inbound side (peer-vs-previous-peer
	 * drift log); the outbound report exists to be STABLE.
	 *
	 * When the peer sent UPDATE_SA_ADDRESSES (an actual or
	 * suspected re-bind), re-pin the digests from the current
	 * endpoints before replaying: after a genuine address
	 * update the new baseline must track the new binding, and
	 * this message's reply carries the re-pinned values.
	 */
	if (ike_sa->mobike_update) {
		rc_vchar_t *hs, *hd;
		struct rc_addrlist *pub =
		    ikev2_natd_public_address(ike_sa->rmconf);

		if (!ike_sa->local || !ike_sa->remote)
			return -1;
		if (pub && pub->a.ipaddr)
			hs = natt_create_hash(ike_sa, pub->a.ipaddr, TRUE);
		else
			hs = natt_create_hash(ike_sa, ike_sa->local, TRUE);
		hd = natt_create_hash(ike_sa, ike_sa->remote, TRUE);
		if (!hs || !hd) {
			if (hs)
				rc_vfree(hs);
			if (hd)
				rc_vfree(hd);
			return -1;
		}
		memcpy(ike_sa->natd_init_src_hash, hs->v, 20);
		memcpy(ike_sa->natd_init_dst_hash, hd->v, 20);
		rc_vfree(hs);
		rc_vfree(hd);
		ike_sa->mobike_update = 0;
	}
	n = ikev2_notify_payload(IKEV2_NOTIFY_PROTO_NONE, 0, 0,
				 IKEV2_NAT_DETECTION_SOURCE_IP,
				 ike_sa->natd_init_src_hash, 20);
	if (!n)
		goto end;
	ikev2_payloads_push(payl, IKEV2_PAYLOAD_NOTIFY, n, TRUE);
	n = ikev2_notify_payload(IKEV2_NOTIFY_PROTO_NONE, 0, 0,
				 IKEV2_NAT_DETECTION_DESTINATION_IP,
				 ike_sa->natd_init_dst_hash, 20);
	if (!n)
		goto end;
	ikev2_payloads_push(payl, IKEV2_PAYLOAD_NOTIFY, n, TRUE);
	ret = 0;

      end:
	return ret;
}

void
ikev2_createchild_responder_send(struct ikev2_sa *ike_sa,
				 struct ikev2_child_sa *child_sa)
{
	isakmp_log(ike_sa, 0, 0, 0, PLOG_INFO, PLOGLOC,
	   "CREATE_CHILD_SA response: msgid=%u child=%p dhgrp=%u dhpub=%s state=%d\n",
	   child_sa->message_id, child_sa,
	   child_sa->dhgrp ? child_sa->dhgrp->transform_id : 0,
	   child_sa->dhpub ? "Y" : "n", child_sa->state);

	rc_vchar_t *sa = 0;
	rc_vchar_t *ke = 0;
	struct ikev2_payloads payl;
	rc_vchar_t *pkt = NULL;

	/*
	 * send HDR, SK {[N(IPCOMP_SUPPORTED)],
	 *               [N(USE_TRANSPORT_MODE)],
	 *               [N(ESP_TFC_PADDING_NOT_SUPPORTED)],
	 *               [N(NON_FIRST_FRAGMENTS_ALSO)],
	 *               SA, Nr, [KEr], TSi, TSr,
	 *               [N(ADDITIONAL_TS_POSSIBLE)]
	 */

	ikev2_payloads_init(&payl);

	if (ike_sa->natd_report &&
	    (ikev2_nat_traversal(ike_sa->rmconf) == RCT_BOOL_ON ||
	     ikev2_nat_traversal(ike_sa->rmconf) == RCT_NATT_FORCE)) {
		/* RFC 7296 §2.23: NAT_DETECTION over this packet's
		 * endpoints (SRC=local, DST=remote), same as INIT. */
		if (ikev2_push_natd_report(ike_sa, &payl) < 0)
			isakmp_log(ike_sa, 0, 0, 0, PLOG_PROTOWARN, PLOGLOC,
				   "failed to add NAT_DETECTION "
				   "report for CREATE_CHILD_SA reply\n");
		else
			isakmp_log(ike_sa, 0, 0, 0,
				   PLOG_INFO, PLOGLOC,
				   "NAT_DETECTION report in "
				   "CREATE_CHILD_SA reply\n");
		ike_sa->natd_report = 0;
	}

	if (child_sa->state != IKEV2_CHILD_STATE_MATURE) {
		TRACE((PLOGLOC, "child state %d, aborting exchange\n",
		       child_sa->state));
		ikev2_payloads_push(&payl, IKEV2_PAYLOAD_NOTIFY,
				    ikev2_notify_payload(0, 0, 0,
							 IKEV2_INVALID_SYNTAX,
							 0, 0),
				    TRUE);
		goto send_response;
	}

	/* re-offer ADDKE (type-6) in the CREATE_CHILD response: the response
	 * SA is packed straight from my_proposal, and the rekey branch may not
	 * reach ikev2_create_child_responder's own reoffer; cover it here so a
	 * peer that offered ADDKE (or addke_unrequested) gets type-6 echoed. */
	ikev2_child_maybe_reoffer_addke(child_sa);

	sa = ikev2_construct_sa(child_sa);
	if (!sa)
		goto fail;

	if (child_sa->dhpub) {
		struct ikev2payl_ke_h dhgrp_hdr;

		dhgrp_hdr.dh_group_id = htons(child_sa->dhgrp->transform_id);
		dhgrp_hdr.reserved = 0;
		ke = rc_vprepend(child_sa->dhpub, &dhgrp_hdr, sizeof(dhgrp_hdr));
		if (!ke)
			goto fail;
	}

	/*
	 * [CP(CFG_REPLY)]
	 */
	if (child_sa->child_param.cfg_payload)
		ikev2_payloads_push(&payl, IKEV2_PAYLOAD_CONFIG,
				    child_sa->child_param.cfg_payload, FALSE);

	/* RFC 8983 s4: shared IP4_ALLOWED/IP6_ALLOWED emit beside a
	 * lease-assigning CFG_REPLY (same helper as the childful IKE_AUTH
	 * responder, so both builders announce the supported family). */
	ikev2_push_ip_allowed(ike_sa, &payl, child_sa);

#ifdef notyet
	/*
	 * [N(IPCOMP_SUPPORTED)]
	 */
#endif

	/*
	 * [N(USE_TRANSPORT_MODE)]
	 */
	if (child_sa->child_param.use_transport_mode) {
		ikev2_payloads_push(&payl, IKEV2_PAYLOAD_NOTIFY,
				    ikev2_notify_payload(IKEV2_NOTIFY_PROTO_NONE,
							 0, 0,
							 IKEV2_USE_TRANSPORT_MODE,
							 0, 0),
				    TRUE);
	}

	/*
	 * [N(ESP_TFC_PADDING_NOT_SUPPORTED)]
	 */
	if (ikev2_esp_tfc_padding_not_supported) {
		ikev2_payloads_push(&payl, IKEV2_PAYLOAD_NOTIFY,
				    ikev2_notify_payload(IKEV2_NOTIFY_PROTO_NONE,
							 0, 0,
							 IKEV2_ESP_TFC_PADDING_NOT_SUPPORTED,
							 0, 0),
				    TRUE);
	}

#ifdef notyet
	/*
	 * [N(NON_FIRST_FRAGMENTS_ALSO)]
	 */
#endif

	/*
	 * RFC 9370 s2.2.4: when the CREATE_CHILD_SA selected an ADDKE
	 * transform, the response MUST carry the ADDITIONAL_KEY_EXCHANGE
	 * notification (16441) with responder-chosen link data; the
	 * initiator echoes it in the IKE_FOLLOWUP_KE request so we can
	 * associate the followup with this child.
	 */
	if (child_sa->addke_pending && child_sa->addke_link) {
		ikev2_payloads_push(&payl, IKEV2_PAYLOAD_NOTIFY,
				    ikev2_notify_payload(IKEV2_NOTIFY_PROTO_NONE,
							 0, 0,
							 IKEV2_ADDITIONAL_KEY_EXCHANGE,
							 child_sa->addke_link->v,
							 child_sa->addke_link->l),
				    TRUE);
		TRACE((PLOGLOC,
		       "ADDKE: attached ADDITIONAL_KEY_EXCHANGE link "
		       "(%zu bytes) to CREATE_CHILD_SA response\n",
		       child_sa->addke_link->l));
	}

	/*
	 * SA, Nr, [KEr], TSi, TSr
	 */
	ikev2_payloads_push(&payl, IKEV2_PAYLOAD_SA, sa, FALSE);
	ikev2_payloads_push(&payl, IKEV2_PAYLOAD_NONCE, child_sa->n_r, FALSE);
	if (ke)
		ikev2_payloads_push(&payl, IKEV2_PAYLOAD_KE, ke, FALSE);
	ikev2_payloads_push(&payl, IKEV2_PAYLOAD_TS_I, child_sa->child_param.ts_i, FALSE);
	ikev2_payloads_push(&payl, IKEV2_PAYLOAD_TS_R, child_sa->child_param.ts_r, FALSE);

#ifdef notyet
	if (param.additional_ts_possible)
		ikev2_payloads_push(&payl, IKEV2_PAYLOAD_NOTIFY,
				    ikev2_notify_payload(IKEV2_NOTIFY_PROTO_...,
							 IKEV2_ADDITIONAL_TS_POSSIBLE,
							 0, 0),
				    TRUE);
#endif

      send_response:
	ikev2_push_cookie2_echo(ike_sa, &payl);
	{
		int t_i;
		for (t_i = 0; t_i < payl.num; t_i++)
			isakmp_log(ike_sa, child_sa->parent->local, child_sa->parent->remote,
			    0, PLOG_DEBUG, PLOGLOC,
			    "CHILD_RESP payl[%d] type=%d len=%zu\n",
			    t_i, payl.payloads[t_i].type,
			    payl.payloads[t_i].data ? payl.payloads[t_i].data->l : 0);
		/*
		 * Responder-rekey diagnostics: dump the exact SA proposal
		 * we packed (transform types/ids, DH group, SPI) and the
		 * keymat inputs, so an iOS-instantiated rekey that ends in
		 * DELETE IKE_SA can be compared byte-for-byte against the
		 * request's accepted proposal.  The 07:00:40 run on
		 * 0ead7d5 was wire-clean yet iOS tore the IKE_SA down
		 * without ever sending ESP on the new child.
		 */
		if (sa) {
			char hx[128];
			size_t hl = sa->l < 40 ? sa->l : 40;
			size_t i;
			for (i = 0; i < hl && i * 2 + 2 < sizeof(hx); i++)
				snprintf(&hx[i * 2], 3, "%02x",
				    ((u_char *)sa->v)[i]);
			hx[i * 2] = '\0';
			isakmp_log(ike_sa, child_sa->parent->local, child_sa->parent->remote,
			    0, PLOG_DEBUG, PLOGLOC,
			    "CHILD_RESP SA len=%zu spi(prop+1)=0x%08x dhgrp_id=%u "
			    "n_i.len=%zu n_r.len=%zu g_ir.len=%zu%s%s%s "
			    "sa_hex=%s\n",
			    sa->l,
			    child_sa->my_proposal && child_sa->my_proposal[1] &&
			    child_sa->my_proposal[1]->prop ?
			    (unsigned)get_uint32(child_sa->my_proposal[1]->prop + 1) : 0,
			    child_sa->dhgrp ? child_sa->dhgrp->transform_id : 0,
			    child_sa->n_i ? child_sa->n_i->l : 0,
			    child_sa->n_r ? child_sa->n_r->l : 0,
			    child_sa->g_ir ? child_sa->g_ir->l : 0,
			    child_sa->dhpub ? " dhpub=Y" : "",
			    child_sa->g_ir ? " g_ir=Y" : "",
			    child_sa->peer_proposal ? " peer_prop=Y" : "",
			    hx);
		}
		/*
		 * Dump the exact bytes we are about to put on the wire
		 * beyond the SA: KEr (dhgrp_hdr + dhpub), TSi, TSr.
		 * These are the only remaining unlogged response fields;
		 * a responder-rekey death (09:08 / 11:55) with clean SA
		 * and keymat hashes makes the TS/KEr content the last
		 * byte-level suspect.
		 */
		{
			char hx[160];
			size_t i;
			struct {
				const char *tag;
				rc_vchar_t *d;
			} dump[] = {
				{ "KEr", ke },
				{ "TSi", child_sa->child_param.ts_i },
				{ "TSr", child_sa->child_param.ts_r },
			};
			size_t d_i;
			for (d_i = 0; d_i < sizeof(dump) / sizeof(dump[0]);
			    d_i++) {
				rc_vchar_t *d = dump[d_i].d;
				size_t hl;
				if (!d) {
					isakmp_log(ike_sa,
					    child_sa->parent->local,
					    child_sa->parent->remote, 0,
					    PLOG_DEBUG, PLOGLOC,
					    "CHILD_RESP %s=NULL\n",
					    dump[d_i].tag);
					continue;
				}
				hl = d->l < (sizeof(hx) - 1) / 2 ? d->l
				    : (sizeof(hx) - 1) / 2;
				for (i = 0; i < hl && i * 2 + 2 < sizeof(hx);
				    i++)
					snprintf(&hx[i * 2], 3, "%02x",
					    ((u_char *)d->v)[i]);
				hx[i * 2] = '\0';
				isakmp_log(ike_sa, child_sa->parent->local,
				    child_sa->parent->remote, 0, PLOG_DEBUG,
				    PLOGLOC,
				    "CHILD_RESP %s len=%zu hex(<=%zu)=%s\n",
				    dump[d_i].tag, d->l, hl, hx);
			}
		}
		if (child_sa->peer_proposal) {
			struct prop_pair *pr;
			unsigned pn = 0;
			for (pr = child_sa->peer_proposal; pr;
			     pr = pr->next, pn++) {
				struct prop_pair *t2;
				isakmp_log(ike_sa, child_sa->parent->local,
				    child_sa->parent->remote, 0, PLOG_DEBUG,
				    PLOGLOC,
				    "CHILD_RESP peer_prop[%u] proto=%d "
				    "spi_size=%d trns:",
				    pn,
				    pr->prop ? pr->prop->proto_id : -1,
				    pr->prop ? pr->prop->spi_size : -1);
				for (t2 = pr->tnext; t2; t2 = t2->next) {
					struct ikev2transform *tr =
					    (struct ikev2transform *)t2->trns;
					if (!tr)
						continue;
					isakmp_log(ike_sa,
					    child_sa->parent->local,
					    child_sa->parent->remote, 0,
					    PLOG_DEBUG, PLOGLOC,
					    "  type=%u id=%u len=%u\n",
					    tr->transform_type,
					    get_uint16(&tr->transform_id),
					    get_uint16(&tr->transform_length));
				}
			}
		}
	}
	pkt = ikev2_packet_construct(IKEV2EXCH_CREATE_CHILD_SA,
				     (ike_sa->is_initiator ? IKEV2FLAG_INITIATOR : 0) |
				     IKEV2FLAG_RESPONSE, child_sa->message_id,
				     ike_sa, &payl);
	if (!pkt)
		goto fail;

	if (ikev2_transmit_response(ike_sa, pkt, child_sa->parent->local, child_sa->parent->remote) != 0)
		goto fail;
	pkt = NULL;	/* owned by response_info now */

      done:
	/* FU-PRE3: on a failed transmit the caller still owns pkt */
	if (pkt)
		rc_vfree(pkt);
	if (ke)
		rc_vfree(ke);
	if (sa)
		rc_vfree(sa);
	ikev2_payloads_destroy(&payl);
	return;

      fail:
	isakmp_log(ike_sa, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC,
		   "failed sending CREATE_CHILD response for internal error\n");
	++isakmpstat.fail_send_packet;
	/* no way to recover.  should abort? */
	goto done;
}

/*
 * compare nonce
 * (to determine lowest of nonces.  draft-17 section 2.8)
 */
int
ikev2_noncecmp(rc_vchar_t *n1, rc_vchar_t *n2)
{
	size_t len;
	int result;

	len = (n1->l < n2->l) ? n1->l : n2->l;
	result = memcmp(n1->v, n2->v, len);
	if (result != 0)
		return result;
	if (n1->l < n2->l)
		return -1;
	if (n1->l > n2->l)
		return 1;
	return 0;
}

/*
 * Map a child's preceding_satype (the SA it is rekeying) to the IKE v2
 * proposal protocol id used to look that SA up.  0 when the child is not a
 * rekey.  Shared by ikev2_initiator_rekey_finalize() and the RFC 9370
 * §2.2.4 rekey-collision check so the two never drift.
 */
static unsigned int
ikev2_child_rekey_proto(struct ikev2_child_sa *child_sa)
{
	if (child_sa->preceding_satype == 0)
		return 0;
	return (child_sa->preceding_satype == RCT_SATYPE_ESP ?
		IKEV2PROPOSAL_ESP : IKEV2PROPOSAL_AH);
}

/*
 * RFC 7296 §2.8 initiator rekey finalize, shared by the plain CREATE_CHILD
 * finalize path (ikev2_createchild_initiator_recv) and the ADDKE completion
 * (ikev2_initiator_followup_complete, after the IKE_FOLLOWUP_KE installs the
 * rekeyed child with the KEM keymat).  The replaced (preceding) SA is cleared
 * once the new child is live.  On a rekey collision it follows the draft-17
 * rule: keep both NEW SAs briefly and the one created with the lowest of the
 * four nonces is closed by the endpoint that created it — here we close our
 * just-rekeyed child if it loses, otherwise leave both (the duplicate's
 * creator clears its own).  The caller decides whether to call us at all:
 * the plain path defers while addke_pending so the followup can install the
 * KEM child first.
 */
void
ikev2_initiator_rekey_finalize(struct ikev2_sa *ike_sa,
			       struct ikev2_child_sa *child_sa)
{
	struct ikev2_child_sa *old_child_sa;
	struct ikev2_child_sa *duplicate_child_sa;

	if (ikev2_child_rekey_proto(child_sa) == 0)
		return;

	old_child_sa = ikev2_find_child_sa_by_spi(ike_sa,
	    ikev2_child_rekey_proto(child_sa),
	    child_sa->preceding_spi, MINE);
	if (old_child_sa == NULL) {
		TRACE((PLOGLOC,
		       "can't find preceding sa satype %d spi 0x%x\n",
		       child_sa->preceding_satype,
		       child_sa->preceding_spi));
		return;
	}

	if (old_child_sa->rekey_duplicate) {
		/*
		 * (draft-17) A rekey collision may temporarily create two
		 * similar SAs; accept packets through either, and the SA
		 * created with the lowest of the four nonces used in the two
		 * exchanges SHOULD be closed by the endpoint that created it.
		 */
		duplicate_child_sa =
		    ikev2_find_child_sa(ike_sa,
					TRUE,
					old_child_sa->rekey_duplicate_message_id);
		if (duplicate_child_sa == NULL) {
			TRACE((PLOGLOC,
			       "can't find duplicate child_sa (message_id 0x%08x\n",
			       old_child_sa->rekey_duplicate_message_id));
		} else {
			rc_vchar_t *n1;
			rc_vchar_t *n2;

			TRACE((PLOGLOC, "checking duplicate...\n"));
			n1 = (ikev2_noncecmp(child_sa->n_i, child_sa->n_r) < 0) ?
			    child_sa->n_i :
			    child_sa->n_r;
			n2 = (ikev2_noncecmp(duplicate_child_sa->n_i,
					     duplicate_child_sa->n_r) < 0) ?
			    duplicate_child_sa->n_i :
			    duplicate_child_sa->n_r;
			if (ikev2_noncecmp(n1, n2) < 0) {
				/* our just-rekeyed child has the lowest
				 * nonce: close it (RFC 7296 §2.8.2) */
				TRACE((PLOGLOC, "need initiating delete\n"));
				ikev2_child_delete(child_sa);
			} else {
				TRACE((PLOGLOC, "leave it\n"));
			}
		}
		return;
	}

	/*
	 * RFC 7296 2.8: "when the new one is established, delete the old
	 * one".  The rekey initiator deletes the replaced child SA once the
	 * new SA is live; ikev2_child_delete() sends the DELETE payload (old
	 * SPI) via an Informational exchange and removes the inbound SADB
	 * now, outbound when the response arrives.  Skipping this left the
	 * old SA resident and iOS deleted the IKE_SA ~30 s after every
	 * completed rekey.
	 */
	isakmp_log(ike_sa, 0, 0, 0, PLOG_INFO, PLOGLOC,
	    "rekey complete: deleting old child spi=0x%08x\n",
	    child_sa->preceding_spi);
	ikev2_child_delete(old_child_sa);
}

void
ikev2_createchild_initiator_recv(struct ikev2_sa *ike_sa, rc_vchar_t *msg,
				 struct sockaddr *remote,
				 struct sockaddr *local)
{
	struct ikev2_header *ikehdr;
	uint32_t message_id;
	struct ikev2_payload_header *p;
	int type;
	struct ikev2_payload_header *nonce = 0;
	struct ikev2_payload_header *sa = 0;
	struct ikev2payl_ke *ke = 0;
	struct ikev2_payload_header *ts_i = 0;
	struct ikev2_payload_header *ts_r = 0;
	rc_vchar_t *n_r;
	rc_vchar_t *g_r = 0;
	struct ikev2_child_param child_param;
	struct ikev2_child_sa *child_sa;

	ikev2_child_param_init(&child_param);

	ikehdr = (struct ikev2_header *)msg->v;
	message_id = get_uint32(&ikehdr->message_id);
	child_sa = ikev2_find_request(ike_sa, message_id);
	if (child_sa && child_sa->state == IKEV2_CHILD_STATE_REQUEST_SENT) {
		if (child_sa->callback) {
			child_sa->callback(REQUEST_CALLBACK_RESPONSE,
					   child_sa, msg);
		} else {
			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_INTWARN, PLOGLOC,
				   "no callback defined for response\n");
		}
		goto done;
	}
	if (!child_sa
	    || child_sa->state != IKEV2_CHILD_STATE_WAIT_RESPONSE)
		goto unexpected;
	/* commit the window only on a real WAIT_RESPONSE match (mirrors the
	 * informational_initiator_recv fix in d627063): a duplicate or
	 * unknown CREATE_CHILD response must not stop retransmit of the
	 * request actually in flight (review 2026-09-24). */
	ikev2_update_message_id(ike_sa, message_id, TRUE);

#ifdef notyet
	if (Notify) {

	}
#endif

	/*
	 * expect HDR, SK {SA, Nr, [KEr], TSi, TSr}
	 */
	/* optional N(ADDITIONAL_TS_POSSIBLE) */
	p = (struct ikev2_payload_header *)(ikehdr + 1);
	for (type = ikehdr->next_payload;
	     type != IKEV2_NO_NEXT_PAYLOAD;
	     POINT_NEXT_PAYLOAD(p, type)) {
		switch (type) {
		case IKEV2_PAYLOAD_ENCRYPTED:
			break;
		case IKEV2_PAYLOAD_NONCE:
			if (nonce)
				goto duplicate;
			nonce = p;
			break;
		case IKEV2_PAYLOAD_SA:
			if (sa)
				goto duplicate;
			sa = p;
			break;
		case IKEV2_PAYLOAD_KE:
			if (ke)
				goto duplicate;
			ke = (struct ikev2payl_ke *)p;
			break;
		case IKEV2_PAYLOAD_TS_I:
			if (ts_i)
				goto duplicate;
			ts_i = p;
			break;
		case IKEV2_PAYLOAD_TS_R:
			if (ts_r)
				goto duplicate;
			ts_r = p;
			break;
		case IKEV2_PAYLOAD_NOTIFY:
			if (createchild_init_recv_notify
			    (ike_sa, p, &child_param, child_sa) < 0) {
				goto done;
			}
			break;
		case IKEV2_PAYLOAD_VENDOR_ID:
			/* A Vendor ID payload may be sent as part of any message. */
			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_PROTOWARN, PLOGLOC,
				   "vendor id payload ignored\n");
			++isakmpstat.payload_ignored;
			break;

		default:
			if (payload_is_critical(p)
			    || ikev2_payload_type_is_critical(type)) {
				isakmp_log(ike_sa, local, remote, msg,
					   PLOG_PROTOERR, PLOGLOC,
					   "unexpected critical payload (type %d)\n",
					   type);
				++isakmpstat.unexpected_payload;
				goto unsupported_critical_payload;
			}
			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_PROTOWARN, PLOGLOC,
				   "unexpected noncritical payload (type %d) ignored\n",
				   type);
			++isakmpstat.payload_ignored;
			break;
		}
	}

	if (!(sa && nonce && ts_i && ts_r))
		goto malformed_message;

	n_r = isakmp_p2v((struct isakmp_gen *)nonce);
	if (!n_r)
		goto fail;

	if (child_sa->n_r)
		goto fail;
	child_sa->n_r = n_r;

	if (child_sa->dhpriv) {
		struct algdef *dhdef;
		unsigned int dhlen;

		if (!ke)
			goto malformed_message;
		dhdef = child_sa->dhgrp;
		if (!dhdef)
			dhdef = ikev2_dhinfo(get_uint16(&ke->ke_h.dh_group_id));
		if (!dhdef)
			goto malformed_message;

		if (get_uint16(&ke->ke_h.dh_group_id) != dhdef->transform_id) {
			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_PROTOERR, PLOGLOC,
				   "received KE type %d, expected %d\n",
				   get_uint16(&ke->ke_h.dh_group_id),
				   dhdef->transform_id);
			++isakmpstat.unexpected_payload;	/* ??? */
			goto abort;
		}
		dhlen = get_payload_length(&ke->header) -
			sizeof(struct ikev2payl_ke);
		if (dhlen != dh_value_len((struct dhgroup *)dhdef->definition)) {
			isakmp_log(ike_sa, local, remote, msg,
				   PLOG_INTERR, PLOGLOC,
				   "invalid KE payload (data length %u != %zu)\n",
				   dhlen,
				   dh_value_len((struct dhgroup *)dhdef->definition));
			++isakmpstat.malformed_payload;
			goto abort;
		}

		dhlen = get_payload_length(&ke->header) -
			sizeof(struct ikev2payl_ke);
		g_r = rc_vnew((uint8_t *)(ke + 1), dhlen);
		if (oakley_dh_compute((struct dhgroup *)dhdef->definition,
				      child_sa->dhpub, child_sa->dhpriv,
				      g_r, &child_sa->g_ir) != 0) {
			TRACE((PLOGLOC, "failed dh_compute\n"));
			goto fail;
		}
	}

	if (ikev2_update_child(child_sa, sa, ts_i, ts_r, &child_param) != 0) {
		/*
		 * G02: the CHILD-SA install is a transaction.  A failed
		 * install (keymat alloc, proposal_to_ipsec, ...) aborted the
		 * new child inside ikev2_update_child() -- it was NOT moved
		 * to MATURE.  We must NOT run the initiator rekey finalize
		 * here: that would delete the old, still-live child whose
		 * replacement was never established.  ikev2_child_abort()
		 * already preserved the old child (cleared rekey_inprogress,
		 * armed backoff) and set the new child EXPIRED so its partial
		 * outbound SA is torn down.  Just bail -- no success path, no
		 * old-child delete.
		 */
		goto done;
	}

	/*
	 * RFC 9370 s2.2.4: an ADDKE child rekey defers the keymat/XFRM
	 * install inside ikev2_update_child() until the IKE_FOLLOWUP_KE
	 * supplies SK(1).  The rekey must NOT be finalized here while
	 * the child is still addke_pending: deleting the old child now
	 * would tear down the live SA before the followup installs the
	 * rekeyed one (SA interruption; and if the followup were lost
	 * the child would be left dead).  The old-child delete and
	 * "rekey complete" are deferred to the ADDKE completion
	 * (ikev2_initiator_followup_complete).
	 */
	if (child_sa->preceding_satype != 0 && !child_sa->addke_pending)
		ikev2_initiator_rekey_finalize(ike_sa, child_sa);

      done:
	if (g_r)
		rc_vfree(g_r);
	ikev2_child_param_destroy(&child_param);

	/* if there are still more pending request, start it */
	child_sa = ikev2_choose_pending_child(ike_sa, TRUE);
	if (child_sa)
		ikev2_wakeup_child_sa(child_sa);

	return;

      abort:
	if (child_sa)
		ikev2_child_abort(child_sa, ECONNREFUSED); /* ??? */
	goto done;

      malformed_message:
	isakmp_log(ike_sa, local, remote, msg,
		   PLOG_PROTOERR, PLOGLOC, "packet lacks expected payload\n");
	++isakmpstat.malformed_message;
	goto abort;
      duplicate:
	isakmp_log(ike_sa, local, remote, msg,
		   PLOG_PROTOERR, PLOGLOC, "unexpected duplicated payloads\n");
	++isakmpstat.duplicate_payload;
	goto abort;
      unexpected:
	isakmp_log(ike_sa, local, remote, msg,
		   PLOG_PROTOERR, PLOGLOC, "unexpected message\n");
	++isakmpstat.unexpected_packet;
	goto abort;

      unsupported_critical_payload:
	goto abort;

      fail:
	isakmp_log(ike_sa, local, remote, msg,
		   PLOG_INTERR, PLOGLOC,
		   "failed processing CREATE_CHILD_SA response for internal error\n");
	++isakmpstat.fail_process_packet;
	goto abort;
}

/*
 * RFC 4555 §3.7: the peer listed additional addresses.  When the
 * current path's retransmits are exhausted, probe the next same-family
 * address with COOKIE2 before aborting the SA.  Do not migrate the
 * kernel SAs until that COOKIE2 comes back matching.
 * Returns 1 if a probe was armed, 0 if there is nothing left to try.
 */



/*
 * Dead Peer Detection
 */
void
ikev2_poll(struct ikev2_sa *ike_sa)
{
	struct ikev2_payloads *payl;

	TRACE((PLOGLOC, "ikev2_poll(%p)\n", ike_sa));

	payl = racoon_malloc(sizeof(struct ikev2_payloads));
	ikev2_payloads_init(payl);
	ikev2_informational_initiator_notify(ike_sa, payl);
}

/*
 * parse a SA payload
 */
struct prop_pair **
ikev2_parse_sa(struct isakmp_domain *doi,
	       struct ikev2_payload_header *sa_payload)
{
	struct ikev2payl_sa *sa = (struct ikev2payl_sa *)sa_payload;
	size_t proposal_bytes;
	uint8_t *prop;
	int err;

	proposal_bytes =
		get_payload_length(sa_payload) -
		sizeof(struct ikev2_payload_header);
	prop = (uint8_t *)(sa + 1);
	err = isakmp_check_proposal_syntax(doi, prop, proposal_bytes);
	if (err)
		return 0;

	return isakmp_parse_proposal(doi, prop, proposal_bytes);
}

/*
 * ikev2_check_spi_size() called from isakmp_check_proposal_syntax()
 * through ikev2_doi struct
 */
int
ikev2_check_spi_size(struct isakmp_domain *doi, int proto_id, int spi_size)
{
	/* (draft-ietf-ipsec-ikev2-17)
	 * o  SPI Size (1 octet) - For an initial IKE_SA negotiation,
	 * this field MUST be zero; the SPI is obtained from the
	 * outer header. During subsequent negotiations,
	 * it is equal to the size, in octets, of the SPI of the
	 * corresponding protocol (8 for IKE, 4 for ESP and AH).
	 */
	switch (proto_id) {
	case IKEV2PROPOSAL_IKE:
		if (spi_size != doi->ike_spi_size)
			return -1;
		break;

	case IKEV2PROPOSAL_AH:
	case IKEV2PROPOSAL_ESP:
		if (spi_size != sizeof(uint32_t))
			return -1;
		break;

	default:
		return -1;
	}

	return 0;
}
