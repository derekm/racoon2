/* $Id: ike_conf.c,v 1.162 2009/07/28 05:32:40 fukumoto Exp $ */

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

#include <config.h>

#include <stddef.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <assert.h>
#include <unistd.h>
#include <openssl/sha.h>

#include "racoon.h"
#include "safefile.h"

#include "var.h"
#include "sockmisc.h"
#include "isakmp_impl.h"
#ifdef IKEV1
# include "ikev1_impl.h"
#endif
#include "ikev2_impl.h"
#include "encryptor.h"
#include "dhgroup.h"
#include <openssl/crypto.h>
#include "ike_conf.h"
#include "ike_deprecated.h"
#ifdef IKEV1
# include "ikev1/algorithm.h"
# include "ikev1/ikev1_natt.h"
# include "ikev1/ipsec_doi.h"
#endif

#include "crypto_impl.h"	/* for eay_get_x509() and such */

#include "plog.h"
#include "debug.h"
#ifdef DEBUG
#  include <stdio.h>
#endif

static struct prop_pair *ikev2_ipsec_sa_to_proplist(struct ikev2_child_sa *,
						    int, struct rcf_sa *, int,
						    int, rc_type);
#ifdef IKEV1
static rc_type ikev1_id_to_rc(unsigned int);
#endif
static rc_type ikev2_id_to_rc(unsigned int);

const char *script_names[SCRIPT_NUM] = {
	"phase1_up", "phase1_down", "phase2_up", "phase2_down",
	"phase1_rekey", "phase2_rekey", "migration"
};

/*
 * default values handling for struct rcf_remote
 */
#ifdef IKEV1
struct rcf_kmp ikev1_default_values = {
	RCT_KMP_IKEV1,		/* kmp_proto    */
	NULL,			/* plog         */
	RCT_BOOL_OFF,		/* passive      */
	RCT_BOOL_OFF,		/* use_coa	*/
	NULL,			/* peers_ipaddr */
	NULL,			/* my_id        */
	NULL,			/* peers_id     */
	NULL,			/* my_pubkey    */
	NULL,			/* peers_pubkey */
	NULL,			/* pre_shared_key */
	RCT_BOOL_OFF,		/* verify_id    */
	RCT_BOOL_ON,		/* verify_pubkey */
	RCT_BOOL_ON,		/* send_cert    */
	RCT_BOOL_ON,		/* send_cert_req */
	IKEV1_DEFAULT_NONCE_SIZE,	/* nonce_size   */
	RCT_BOOL_ON,		/* initial_contact */
	RCT_BOOL_OFF,		/* support_proxy */
	0,			/* selector_check */
	RCT_PCT_STRICT,		/* proposal_check */
	RCT_BOOL_ON,		/* random_pad_content */
	RCT_BOOL_OFF,		/* random_padlen */
	0,			/* max_padlen   */
	IKEV1_DEFAULT_RETRY,	/* max_retry_to_send */
	IKEV1_DEFAULT_INTERVAL_TO_SEND, /* interval_to_send */
	1,			/* times_per_send */
	IKEV1_DEFAULT_LIFETIME_TIME,	/* kmp_sa_lifetime_time */
	IKEV1_DEFAULT_LIFETIME_BYTE,	/* kmp_sa_lifetime_byte */
	IKEV1_DEFAULT_NEGOTIATION_TIMEOUT,	/* kmp_sa_nego_time_limit */
	0,			/* kmp_sa_grace_period */
	IKEV1_DEFAULT_NEGOTIATION_TIMEOUT,	/* ipsec_sa_nego_time_limit */
	NULL,			/* kmp_enc_alg  */
	NULL,			/* kmp_hash_alg */
	NULL,			/* kmp_prf_alg  */
	NULL,			/* kmp_dh_group */
	NULL,			/* kmp_auth_method */
	0,			/* peers_kmp_port */
	RCT_EXM_MAIN,		/* exchange_mode */
	NULL,			/* my_gssapi_id */
	RCT_BOOL_OFF,		/* cookie_required */
	RCT_BOOL_OFF,		/* send_peers_id */
	RCT_BOOL_OFF,		/* need_pfs     */
	RCT_BOOL_ON,		/* nat_traversal */
	IKEV1_DEFAULT_NATK_INTERVAL, /* natk_interval */
	NULL,			/* my_principal */
	NULL,			/* peers_principal */
	0,			/* mobility_role */
	NULL,			/* addresspool */
	0,			/* config_request */
	NULL,			/* cfg_dns */
	NULL,			/* cfg_dhcp */
	NULL,			/* application_version */
	NULL,			/* dns_domain */
	NULL,			/* dnssec_ta */
	NULL,			/* mip6_home_prefix */
	RCT_BOOL_ON,		/* dpd */
	0,			/* dpd_interval */
	5,			/* dpd_retry */
	5,			/* dpd_maxfails */
	{ NULL },		/* script */
	NULL,			/* natd_public_address */
};
#endif

/* iked -C: skip the kernel algorithm probe (needs PF_KEY) */
int ike_conf_check_skip_kernel = 0;

struct rcf_kmp ikev2_default_values = {
	RCT_KMP_IKEV2,		/* kmp_proto    */
	NULL,			/* plog         */
	RCT_BOOL_OFF,		/* passive      */
	RCT_BOOL_OFF,		/* use_coa      */
	NULL,			/* peers_ipaddr */
	NULL,			/* my_id        */
	NULL,			/* peers_id     */
	NULL,			/* my_pubkey    */
	NULL,			/* peers_pubkey */
	NULL,			/* pre_shared_key */
	RCT_BOOL_ON,		/* verify_id    */
	RCT_BOOL_OFF,		/* verify_pubkey */
	RCT_BOOL_OFF,		/* send_cert    */
	RCT_BOOL_OFF,		/* send_cert_req */
	IKEV2_DEFAULT_NONCE_SIZE,	/* nonce_size   */
	RCT_BOOL_OFF,		/* initial_contact */
	RCT_BOOL_OFF,		/* support_proxy */
	RCT_PCT_EXACT,		/* selector_check */
	RCT_PCT_OBEY,		/* proposal_check */
	RCT_BOOL_OFF,		/* random_pad_content */
	RCT_BOOL_OFF,		/* random_padlen */
	0,			/* max_padlen   */
	IKEV2_DEFAULT_RETRY,	/* max_retry_to_send */
	1,			/* interval_to_send */
	1,			/* times_per_send */
	IKEV2_DEFAULT_LIFETIME_TIME,	/* kmp_sa_lifetime_time */
	IKEV2_DEFAULT_LIFETIME_BYTE,	/* kmp_sa_lifetime_byte */
	IKEV2_DEFAULT_NEGOTIATION_TIMEOUT,	/* kmp_sa_nego_time_limit */
	IKEV2_DEFAULT_GRACE_PERIOD,	/* kmp_sa_grace_period */
	IKEV2_DEFAULT_NEGOTIATION_TIMEOUT,	/* ipsec_sa_nego_time_limit */
	NULL,			/* kmp_enc_alg  */
	NULL,			/* kmp_hash_alg */
	NULL,			/* kmp_prf_alg  */
	NULL,			/* kmp_dh_group */
	NULL,			/* kmp_auth_method */
	0,			/* peers_kmp_port */
	0,			/* exchange_mode */
	NULL,			/* my_gssapi_id */
	RCT_BOOL_OFF,		/* cookie_required */
	RCT_BOOL_OFF,		/* send_peers_id */
	RCT_BOOL_OFF,		/* need_pfs     */
	RCT_BOOL_ON,		/* nat_traversal */
	IKEV2_DEFAULT_NATK_INTERVAL, /* natk_interval */
	NULL,			/* my_principal */
	NULL,			/* peers_principal */
	0,			/* mobility_role */
	NULL,			/* addresspool */
	0,			/* config_request */
	NULL,			/* cfg_dns */
	NULL,			/* cfg_dhcp */
	NULL,			/* application_version */
	NULL,			/* dns_domain */
	NULL,			/* dnssec_ta */
	NULL,			/* mip6_home_prefix */
	RCT_BOOL_ON,		/* dpd */
	IKEV2_DEFAULT_POLLING_INTERVAL,	/* dpd_interval */
	0,			/* dpd_retry */
	0,			/* dpd_maxfails */
	{ NULL },		/* script */
	NULL,			/* natd_public_address */
	RCT_BOOL_OFF,		/* addke_required (RFC 9370 downgrade gate) */
	RCT_BOOL_OFF,		/* parent_child_strength (NDcPP FCS_IPSEC_EXT.1.12) */
	RCT_BOOL_OFF,		/* addke_unrequested (responder-driven ADDKE) */
	RCT_BOOL_ON,		/* offer_intermediate (RFC 9242 capability notify) */
	RCT_BOOL_ON,		/* offer_sig_hash_algorithms (RFC 7427 16431) */
	RCT_BOOL_OFF,		/* sig_hash_rsa_pss (prefer RSASSA-PSS sign) */
	RCT_BOOL_OFF,		/* use_ppk (RFC 8784 PPK mixing) */
	RCT_BOOL_OFF,		/* childless (RFC 6023 SA-less IKE_AUTH) */
	RCT_BOOL_OFF,		/* require_config (RFC 6023 mandatory CP(CFG_REQUEST)) */
	RCT_BOOL_OFF,		/* ppk_mandatory (RFC 8784 mandatory_or_not) */
	NULL,			/* ppk_id (RFC 8784 PPK_IDENTIFIER) */
	NULL,			/* radius_server (EAP/RADIUS: none by default) */
	IKEV2_RADIUS_DEFAULT_PORT, /* radius_port */
	NULL,			/* radius_secret_file */
	RCT_BOOL_OFF,		/* use_session_resumption (RFC 5723) */
	NULL,			/* session_resume_ticket_key (file path) */
	IKEV2_DEFAULT_SESSION_RESUME_LIFETIME, /* session_resume_ticket_lifetime */
	RCT_BOOL_OFF,		/* allow_nsa_deprecated: refused unless on */
	RCT_BOOL_OFF,		/* allow_rfc_deprecated: refused unless on */
	RCT_BOOL_OFF,		/* natt_follow_mapping (XFRM_MSG_MAPPING) */
	RCT_BOOL_OFF,		/* tcp_encap (RFC 9329 IKE-over-TCP, off=UDP only) */
	RCT_BOOL_OFF,		/* esp_tcp_encap (ESP-in-TCP espintcp, off=UDP-encap/plain) */
	NULL,			/* redirect_to (RFC 5685; NULL = never redirect) */
	RCT_BOOL_OFF,		/* cert_validate (X.509-from-wire off by default) */
	NULL,			/* ca_file (trust anchor; NULL = default paths) */
	RCT_BOOL_OFF,		/* legacy_split_netmask */
	RCT_BOOL_OFF,		/* cert_intermediates */
	NULL,		/* accept_dns_domain */
	300,		/* redirect_period */
	5,		/* redirect_max */
	RCT_BOOL_OFF,		/* accept_redirect */
	RCT_BOOL_OFF,		/* cert_cn_fallback */
	RCT_BOOL_OFF,		/* allow_wildcard_cert */
	RCT_BOOL_OFF,		/* cert_trust_system */
};

#ifdef IKEV1
static struct rcf_kmp *
ikev1_default(void)
{
	if (rcf_default_head &&
	    rcf_default_head->remote &&
	    rcf_default_head->remote->ikev1)
		return rcf_default_head->remote->ikev1;
	else
		return 0;
}

#define	IKEV1_CONF_ATTR(type_, field_)					\
type_									\
ikev1_ ## field_(struct rcf_remote *conf)				\
{									\
    type_ retval;							\
    IKEV1_CONF(retval, conf, field_, ikev1_default_values.field_);	\
    return retval;							\
}

IKEV1_CONF_ATTR(struct rc_log *, plog)
IKEV1_CONF_ATTR(rc_type, passive)
IKEV1_CONF_ATTR(struct rc_idlist *, my_id)
IKEV1_CONF_ATTR(struct rc_idlist *, peers_id)
IKEV1_CONF_ATTR(struct rc_pklist *, my_pubkey)
IKEV1_CONF_ATTR(struct rc_pklist *, peers_pubkey)
IKEV1_CONF_ATTR(rc_type, verify_id)
IKEV1_CONF_ATTR(rc_type, verify_pubkey)
IKEV1_CONF_ATTR(rc_type, send_cert)
IKEV1_CONF_ATTR(rc_type, send_cert_req)
IKEV1_CONF_ATTR(int, nonce_size)
IKEV1_CONF_ATTR(rc_type, support_proxy)
IKEV1_CONF_ATTR(rc_type, nat_traversal)
IKEV1_CONF_ATTR(rc_type, selector_check)
IKEV1_CONF_ATTR(rc_type, proposal_check)
IKEV1_CONF_ATTR(rc_type, random_pad_content)
IKEV1_CONF_ATTR(rc_type, random_padlen)
IKEV1_CONF_ATTR(int, max_padlen)
IKEV1_CONF_ATTR(int, max_retry_to_send)
IKEV1_CONF_ATTR(int, interval_to_send)
IKEV1_CONF_ATTR(int, times_per_send)
IKEV1_CONF_ATTR(int, kmp_sa_lifetime_time)
IKEV1_CONF_ATTR(int, kmp_sa_lifetime_byte)
IKEV1_CONF_ATTR(int, kmp_sa_nego_time_limit)
IKEV1_CONF_ATTR(int, kmp_sa_grace_period)
IKEV1_CONF_ATTR(int, ipsec_sa_nego_time_limit)
IKEV1_CONF_ATTR(struct rc_alglist *, kmp_enc_alg)
IKEV1_CONF_ATTR(struct rc_alglist *, kmp_hash_alg)
IKEV1_CONF_ATTR(struct rc_alglist *, kmp_dh_group)
IKEV1_CONF_ATTR(struct rc_alglist *, kmp_auth_method)
IKEV1_CONF_ATTR(int, peers_kmp_port)
IKEV1_CONF_ATTR(rc_type, exchange_mode)
IKEV1_CONF_ATTR(rc_vchar_t *, my_gssapi_id)
IKEV1_CONF_ATTR(rc_type, cookie_required)
IKEV1_CONF_ATTR(rc_type, need_pfs)
IKEV1_CONF_ATTR(rc_type, dpd)
IKEV1_CONF_ATTR(int, dpd_interval)
IKEV1_CONF_ATTR(int, dpd_retry)
IKEV1_CONF_ATTR(int, dpd_maxfails)

/* allow_nsa_deprecated / allow_rfc_deprecated in the ikev1 clause (remote,
 * then default clause).  Unset in both falls back to the one builtin
 * default shared with IKEv2 (ikev2_default_values). */
rc_type
ikev1_allow_nsa_deprecated(struct rcf_remote *conf)
{
	rc_type v;

	IKEV1_CONF(v, conf, allow_nsa_deprecated, 0);
	return v ? v : ikev2_default_values.allow_nsa_deprecated;
}

rc_type
ikev1_allow_rfc_deprecated(struct rcf_remote *conf)
{
	rc_type v;

	IKEV1_CONF(v, conf, allow_rfc_deprecated, 0);
	return v ? v : ikev2_default_values.allow_rfc_deprecated;
}


int
ikev1_conf_exmode_to_isakmp(struct rcf_remote *conf)
{
	rc_type code;

	code = ikev1_exchange_mode(conf);
	switch (code) {
	case RCT_EXM_MAIN:
		return ISAKMP_ETYPE_IDENT;
	case RCT_EXM_AGG:
		return ISAKMP_ETYPE_AGG;
	case RCT_EXM_BASE:
		return ISAKMP_ETYPE_BASE;
	default:
		return 0;	/* ??? */
	}
}

/*
 * reads pre_shared_key from file
 */
rc_vchar_t *
ikev1_pre_shared_key(struct rcf_remote *rmconf)
{
	const char *path = 0;
	rc_vchar_t *retbuf = 0;

	if (rmconf &&
	    rmconf->ikev1 &&
	    rmconf->ikev1->pre_shared_key)
		path = rc_vmem2str(rmconf->ikev1->pre_shared_key);
	/* else if default? */

	if (!path)
		return 0;

	retbuf = rcf_readfile(path, PLOGLOC, 1);

	return retbuf;
}


const char *
ikev1_mycertfile(struct rcf_remote *rmconf)
{
	struct rc_pklist *p;

	IKEV1_CONF(p, rmconf, my_pubkey, 0);
	if (!p)
		return 0;
	if (!p->pubkey)		/* unexpected */
		return 0;

	return rc_vmem2str(p->pubkey);
}


const char *
ikev1_myprivfile(struct rcf_remote *rmconf)
{
	struct rc_pklist *p;

	IKEV1_CONF(p, rmconf, my_pubkey, 0);
	if (!p)
		return 0;
	if (!p->privkey)	/* unexpected */
		return 0;
	return rc_vmem2str(p->privkey);
}


const char *
ikev1_peerscertfile(struct rcf_remote *rmconf)
{
	struct rc_pklist *p;

	IKEV1_CONF(p, rmconf, peers_pubkey, 0);
	if (!p)
		return 0;
	if (!p->pubkey)		/* unexpected */
		return 0;

	return rc_vmem2str(p->pubkey);
}


const char *
ikev1_script(struct rcf_remote *rmconf, int script)
{
	char	*s;
	struct rcf_kmp	*def;

	if (rmconf &&
	    rmconf->ikev1 &&
	    rmconf->ikev1->script[script]) {
		s = rmconf->ikev1->script[script];
	} else {
		def = ikev1_default();
		if (!def)
			return NULL;
		s = def->script[script];
	}
	return s;
}
#endif /* IKEV1 */

static struct rcf_kmp *
ikev2_default(void)
{
	if (rcf_default_head &&
	    rcf_default_head->remote &&
	    rcf_default_head->remote->ikev2)
		return rcf_default_head->remote->ikev2;
	else
		return 0;
}

#define	IKEV2_CONF_ATTR(type_, field_)					\
type_									\
ikev2_ ## field_(struct rcf_remote *conf)				\
{									\
    type_ retval;							\
    IKEV2_CONF(retval, conf, field_, ikev2_default_values.field_);	\
    return retval;							\
}

IKEV2_CONF_ATTR(struct rc_log *, plog)
IKEV2_CONF_ATTR(rc_type, passive)
IKEV2_CONF_ATTR(struct rc_idlist *, my_id)
IKEV2_CONF_ATTR(struct rc_idlist *, peers_id)
IKEV2_CONF_ATTR(struct rc_pklist *, my_pubkey)
IKEV2_CONF_ATTR(struct rc_pklist *, peers_pubkey)
IKEV2_CONF_ATTR(rc_type, verify_id)
IKEV2_CONF_ATTR(int, nonce_size)
IKEV2_CONF_ATTR(rc_type, selector_check)
IKEV2_CONF_ATTR(rc_type, random_pad_content)
IKEV2_CONF_ATTR(rc_type, random_padlen)
IKEV2_CONF_ATTR(int, max_padlen)
IKEV2_CONF_ATTR(int, max_retry_to_send)
IKEV2_CONF_ATTR(int, interval_to_send)
IKEV2_CONF_ATTR(int, times_per_send)
IKEV2_CONF_ATTR(int, kmp_sa_lifetime_time)
IKEV2_CONF_ATTR(int, kmp_sa_lifetime_byte)
IKEV2_CONF_ATTR(int, kmp_sa_nego_time_limit)
IKEV2_CONF_ATTR(int, kmp_sa_grace_period)
IKEV2_CONF_ATTR(int, ipsec_sa_nego_time_limit)
IKEV2_CONF_ATTR(struct rc_alglist *, kmp_enc_alg)
IKEV2_CONF_ATTR(struct rc_alglist *, kmp_hash_alg)
IKEV2_CONF_ATTR(struct rc_alglist *, kmp_prf_alg)
IKEV2_CONF_ATTR(struct rc_alglist *, kmp_dh_group)
IKEV2_CONF_ATTR(struct rc_alglist *, kmp_auth_method)
IKEV2_CONF_ATTR(int, peers_kmp_port)
IKEV2_CONF_ATTR(rc_type, cookie_required)
IKEV2_CONF_ATTR(rc_type, send_peers_id)
IKEV2_CONF_ATTR(rc_type, nat_traversal)
IKEV2_CONF_ATTR(int, natk_interval)
IKEV2_CONF_ATTR(rc_type, addke_required)
IKEV2_CONF_ATTR(rc_type, parent_child_strength)
IKEV2_CONF_ATTR(rc_type, addke_unrequested)
IKEV2_CONF_ATTR(struct rc_alglist *, addke_offer)
IKEV2_CONF_ATTR(rc_type, allow_nsa_deprecated)
IKEV2_CONF_ATTR(rc_type, allow_rfc_deprecated)
IKEV2_CONF_ATTR(rc_type, offer_intermediate)
IKEV2_CONF_ATTR(rc_type, offer_sig_hash_algorithms)
IKEV2_CONF_ATTR(rc_type, sig_hash_rsa_pss)
IKEV2_CONF_ATTR(rc_type, use_ppk)
IKEV2_CONF_ATTR(rc_type, childless)
IKEV2_CONF_ATTR(rc_type, natt_follow_mapping)
IKEV2_CONF_ATTR(rc_type, tcp_encap)
IKEV2_CONF_ATTR(rc_type, esp_tcp_encap)
IKEV2_CONF_ATTR(rc_vchar_t *, redirect_to)
IKEV2_CONF_ATTR(rc_type, cert_validate)
IKEV2_CONF_ATTR(rc_vchar_t *, ca_file)
IKEV2_CONF_ATTR(rc_type, legacy_split_netmask)
IKEV2_CONF_ATTR(rc_type, multiple_auth)
IKEV2_CONF_ATTR(int, auth_lifetime)
IKEV2_CONF_ATTR(rc_type, honor_auth_lifetime)
IKEV2_CONF_ATTR(rc_type, ikeauth_child_dh)
IKEV2_CONF_ATTR(rc_type, mobike_initiate)
IKEV2_CONF_ATTR(rc_type, cert_intermediates)
IKEV2_CONF_ATTR(rc_vchar_t *, accept_dns_domain)
IKEV2_CONF_ATTR(int, redirect_period)
IKEV2_CONF_ATTR(int, redirect_max)
IKEV2_CONF_ATTR(rc_type, accept_redirect)
IKEV2_CONF_ATTR(rc_type, cert_cn_fallback)
IKEV2_CONF_ATTR(rc_type, allow_wildcard_cert)
IKEV2_CONF_ATTR(rc_type, cert_trust_system)
IKEV2_CONF_ATTR(rc_type, require_config)
IKEV2_CONF_ATTR(rc_type, ppk_mandatory)
IKEV2_CONF_ATTR(rc_vchar_t *, ppk_id)
IKEV2_CONF_ATTR(rc_vchar_t *, radius_server)
IKEV2_CONF_ATTR(int, radius_port)
IKEV2_CONF_ATTR(rc_vchar_t *, radius_secret_file)
IKEV2_CONF_ATTR(rc_type, use_session_resumption)
IKEV2_CONF_ATTR(rc_vchar_t *, session_resume_ticket_key)
IKEV2_CONF_ATTR(int, session_resume_ticket_lifetime)
IKEV2_CONF_ATTR(struct rc_addrlist *, natd_public_address)
IKEV2_CONF_ATTR(rc_type, need_pfs)
IKEV2_CONF_ATTR(rc_vchar_t *, application_version)
IKEV2_CONF_ATTR(rc_vchar_t *, dns_domain)
IKEV2_CONF_ATTR(rc_vchar_t *, dnssec_ta)
IKEV2_CONF_ATTR(int, dpd_interval)

rc_type ikev2_config_required(struct rcf_remote *conf)
{
	return ikev2_require_config(conf);
}

/* RFC 8784 s5: obtain the PPK secret bytes for a remote.  The secret is
 * the raw content of $SYSCONFDIR/ppk/<ppk_id>.bin — a use_ppk session
 * REQUIRES the provisioned file and aborts without it (fail-closed; there
 * is deliberately no test/build SHA-256 fallback, since a deterministic
 * hash of the public ppk_id is not a secret).  A config keyword
 * carrying a literal PPK value is deliberately NOT exposed -- no secret
 * may ever sit in a committed configuration.  Caller owns the returned
 * buffer (cleanse with OPENSSL_cleanse before rc_vfree). */
rc_vchar_t *
ikev2_ppk_load(struct rcf_remote *rmconf)
{
	rc_vchar_t *ppk_id;
	char path[512];
	rc_vchar_t *ret;

	ppk_id = ikev2_ppk_id(rmconf);
	if (!ppk_id || ppk_id->l == 0)
		return 0;

	/* ppk_id is a bare token (RFC 8784 identity), never a path: it is
	 * used to build $SYSCONFDIR/ppk/<ppk_id>.bin.  Reject any '/' or a
	 * '..' component so a malicious config value cannot escape the ppk/
	 * directory via path traversal. */
	if (memchr(ppk_id->v, '/', ppk_id->l) ||
	    (ppk_id->l >= 2 &&
	     memcmp((const char *)ppk_id->v, "..", 2) == 0)) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "ppk_id '%.*s' must be a bare token (no '/', no '..') — "
		     "refusing to build a PPK path\n",
		     (int)ppk_id->l, (const char *)ppk_id->v);
		return 0;
	}

	if (snprintf(path, sizeof(path), SYSCONFDIR "/ppk/%.*s.bin",
		     (int)ppk_id->l, (const char *)ppk_id->v) >= (int)sizeof(path)) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "ppk_id too long for $SYSCONFDIR/ppk/<ppk_id>.bin\n");
		return 0;
	}

	if (access(path, R_OK) == 0) {
		ret = rcf_readfile(path, PLOGLOC, 1);
		if (ret)
			return ret;
		/* fall through: file exists but could not be read */
	}

	/* RFC 8784 fail-closed: a USE_PPK session REQUIRES the provisioned
	 * secret file.  There is deliberately NO non-secret test default
	 * (a deterministic hash of the public ppk_id is not a secret, and a
	 * deterministic value makes two peers "match" with nothing secret).
	 * Missing/unreadable file always aborts the session — both optional
	 * and mandatory PPK modes — so a misconfigured deployment can never
	 * silently negotiate a non-secret PPK.  The matrix provisions
	 * $SYSCONFDIR/ppk/<ppk_id>.bin with real bytes instead of relying on
	 * a fallback.  Caller (ikev2_ppk_apply) treats NULL as fatal. */
	plog(PLOG_INTERR, PLOGLOC, NULL,
	     "RFC 8784: PPK secret file %s missing or unreadable — refusing "
	     "to derive a PPK; provision %s with the peer's shared secret "
	     "(fail-closed, no fallback)\n",
	     path, path);
	return 0;
}

static int
rcf_get_addresspool(rc_vchar_t *name, struct rcf_addresspool **pool)
{
	int	retval = -1;
	struct rcf_addresspool	*p;

	for (p = rcf_addresspool_head; p; p = p->next) {
		if (rc_vmemcmp(p->index, name) == 0) {
			*pool = p;
			retval = 0;
			break;
		}
	}
	return retval;
}

struct rcf_addresspool *
ikev2_addresspool(struct rcf_remote *conf)
{
	rc_vchar_t		*pool_name;
	struct rcf_addresspool	*pool;

	IKEV2_CONF(pool_name, conf, addresspool, NULL);
	if (!pool_name)
		return 0;

	if (rcf_get_addresspool(pool_name, &pool) == 0)
		return pool;
	return 0;
}

#define	IKEV2_CFG(fname, bit)						\
rc_type									\
fname(struct rcf_remote *conf)						\
{									\
	int val;							\
									\
	IKEV2_CONF(val, conf, config_request,				\
		   ikev2_default_values.config_request);		\
	if (val & bit)							\
		return RCT_BOOL_ON;					\
	else								\
		return RCT_BOOL_OFF;					\
}

IKEV2_CFG(ikev2_cfg_application_version, RCF_REQ_APPLICATION_VERSION)
IKEV2_CFG(ikev2_cfg_dns_domain, RCF_REQ_DNS_DOMAIN)
IKEV2_CFG(ikev2_cfg_dnssec_ta, RCF_REQ_DNSSEC_TA)
IKEV2_CFG(ikev2_cfg_ip4_dns, RCF_REQ_IP4_DNS)
IKEV2_CFG(ikev2_cfg_ip6_dns, RCF_REQ_IP6_DNS)
IKEV2_CFG(ikev2_cfg_ip4_nbns, RCF_REQ_IP4_NBNS)
IKEV2_CFG(ikev2_cfg_ip4_dhcp, RCF_REQ_IP4_DHCP)
IKEV2_CFG(ikev2_cfg_ip6_dhcp, RCF_REQ_IP6_DHCP)
IKEV2_CFG(ikev2_cfg_mip6prefix, RCF_REQ_MIP6_HOME_PREFIX)
IKEV2_CFG(ikev2_cfg_ip4_address, RCF_REQ_IP4_ADDRESS)
IKEV2_CFG(ikev2_cfg_ip6_address, RCF_REQ_IP6_ADDRESS)

#undef IKEV2_CFG

struct rc_addrlist *
ikev2_dns(struct rcf_remote *conf)
{
	struct rc_addrlist	*val;

	IKEV2_CONF(val, conf, cfg_dns, ikev2_default_values.cfg_dns);
	return val;
}

struct rc_idlist *
ikev2_multi_auth_second_id(struct rcf_remote *conf)
{
	struct rc_idlist	*val;

	IKEV2_CONF(val, conf, multi_auth_second_id, NULL);
	return val;
}

struct rc_addrlist *
ikev2_nbns(struct rcf_remote *conf)
{
	struct rc_addrlist	*val;

	IKEV2_CONF(val, conf, cfg_nbns, ikev2_default_values.cfg_nbns);
	return val;
}

struct rc_addrlist *
ikev2_dhcp(struct rcf_remote *conf)
{
	struct rc_addrlist	*val;

	IKEV2_CONF(val, conf, cfg_dhcp, ikev2_default_values.cfg_dhcp);
	return val;
}

struct rc_addrlist *
ikev2_mip6_home_prefix(struct rcf_remote *conf)
{
	struct rc_addrlist	*val;

	IKEV2_CONF(val, conf, cfg_mip6prefix, ikev2_default_values.cfg_mip6prefix);
	return val;
}

int
ike_max_ip4_alloc(struct rcf_remote *conf)
{
	/* stub */
	return 100;
}

int
ike_max_ip6_alloc(struct rcf_remote *conf)
{
	/* stub */
	return 100;
}

const char *
ikev2_script(struct rcf_remote *rmconf, int script)
{
	char	*s;
	struct rcf_kmp	*def;

	if (rmconf &&
	    rmconf->ikev2 &&
	    rmconf->ikev2->script[script]) {
		s = rmconf->ikev2->script[script];
	} else {
		def = ikev2_default();
		if (!def)
			return NULL;
		s = def->script[script];
	}
	return s;
}

/*
 * default values for struct rcf_sa
 */
static struct rcf_sa *
sa_default(void)
{
	if (rcf_default_head &&
	    rcf_default_head->sa)
		return rcf_default_head->sa;
	else
		return 0;
}

/*
 * default values for struct rcf_ipsec
 */
struct rcf_ipsec *
ipsec_default(void)
{
	if (rcf_default_head &&
	    rcf_default_head->ipsec)
		return rcf_default_head->ipsec;
	else
		return 0;
}

/*
 * default values for struct rcf_policy
 */
static struct rcf_policy *
policy_default(void)
{
	if (rcf_default_head &&
	    rcf_default_head->policy)
		return rcf_default_head->policy;
	else
		return 0;
}

rc_type
ike_ipsec_mode(struct rcf_policy *pl)
{
	rc_type retval;

	if (pl && pl->ipsec_mode)	/* XXX */
		return pl->ipsec_mode;

	POLICY_DEFAULT(retval, ipsec_mode, RCT_IPSM_TUNNEL);
	return retval;
}

uint
ike_acceptable_kmp(struct rcf_remote *conf)
{
	if (conf && conf->acceptable_kmp)
		return conf->acceptable_kmp;

	if (rcf_default_head
	    && rcf_default_head->remote
	    && rcf_default_head->remote->acceptable_kmp)
		return rcf_default_head->remote->acceptable_kmp;

	return 0;
}

rc_type
ike_initiate_kmp(struct rcf_remote *remote)
{
	if (remote && remote->initiate_kmp)	/* XXX */
		return remote->initiate_kmp;

	if (rcf_default_head &&
	    rcf_default_head->remote &&
	    rcf_default_head->remote->initiate_kmp)	/* XXX */
		return rcf_default_head->remote->initiate_kmp;

	return RCT_KMP_IKEV2;
}

#ifdef HAVE_SIGNING_C
#if 0
/*
 *
 */
rc_vchar_t *
asn1_sprint(uint8_t *id, size_t id_len)
{
	size_t len;
	rc_vchar_t *buf;
	BIO *bio;

	bio = BIO_new(BIO_mem_s());
	ASN1_item_print(bio,, 0, id);
	len = BIO_get_mem_data(bio, &ptr);
	buf = rbuf_getvb(len);
	if (!buf)
		return 0;
	memcpy(buf->v, ptr, len);
	return buf;
}
#endif

/*
 * find matching pubkey with id_data
 */
/*ARGSUSED*/
rc_vchar_t *
ikev2_public_key(struct ikev2_sa *ike_sa, rc_vchar_t *id_data,
		 struct timeval *due_time)
{
	struct rc_pklist *pk;
	rc_vchar_t *cert = 0;
	rc_vchar_t *pubkey = 0;
	int err;

	/* TRACE((PLOGLOC, "looking for public key for id %s\n", asn1_sprint(id, id_len))); */
#if 0
	struct rc_idlist *id;
	struct ikev2payl_ident_h *idh;
	rc_vchar_t *peer_id = 0;
	rc_type peer_id_type;

	idh = (struct ikev2payl_ident_h *)id_data->v;
	peer_id = rc_vnew((uint8_t *)(idh + 1), id_data->l - sizeof(*idh));
	if (!peer_id)
		goto fail_nomem;
	peer_id_type = ikev2_id_to_rc(idh->id_type);
	for (id = ike_sa->rmconf->ikev2->peers_id; id; id = id->next) {
		if (ike_compare_id(peer_id_type, peer_id, id) == 0)
			goto found;
	}
	plog(PLOG_PROTOERR, PLOGLOC, 0,
	     "peer ID does not match config\n");
	goto done;

      found:
#endif
	for (pk = ike_sa->rmconf->ikev2->peers_pubkey; pk; pk = pk->next) {
		switch (pk->ftype) {
		case RCT_FTYPE_X509PEM:
			{
				const char *pkpath = rc_vmem2str(pk->pubkey);
				/* fopen(NULL) inside eay_get_x509cert() is undefined;
				 * only pass a valid scratch path (UB, RB-03). */
				cert = (pkpath != NULL) ? eay_get_x509cert(pkpath) : NULL;
			}
			if (!cert) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "failed reading cert file (%s)\n",
				     rc_vmem2str(pk->pubkey));
				goto next_pk;
			}

		      x509cert:
			err = eay_check_x509cert(cert, NULL);
			if (err) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "failed verifying certificate authrotiy of cert (%s)\n",
				     rc_vmem2str(pk->pubkey));
				goto next_pk;
			}
			TRACE((PLOGLOC, "using %s\n", rc_vmem2str(pk->pubkey)));
			pubkey = eay_get_x509_pubkey(cert, due_time);
			if (!pubkey) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "failed reading cert file (%s)\n",
				     rc_vmem2str(pk->pubkey));
				goto next_pk;
			}
			rc_vfree(cert);
			goto done;
			break;
		case RCT_FTYPE_PKCS12:
			{
				rc_vchar_t *pk12;
				char *passphrase = 0;	/* XXX */

				{
					const char *pkpath = rc_vmem2str(pk->pubkey);
					/* fopen(NULL) in eay_get_pkcs12() is undefined
					 * (UB, RB-03) */
					pk12 = (pkpath != NULL) ? eay_get_pkcs12(pkpath) : NULL;
				}
				if (pk12) {
					cert = eay_get_pkcs12_x509cert(pk12,
								       passphrase);
					rc_vfree(pk12);
					if (cert)
						goto x509cert;
					plog(PLOG_INTERR, PLOGLOC, 0,
					     "failed extracting X509 cert from PKCS#12 file (%s)\n",
					     rc_vmem2str(pk->pubkey));
				}
			}
			break;
		case RCT_FTYPE_ASCII:
		default:
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "unsupported public key type (%s)\n",
			     rct2str(pk->ftype));
			break;
		}

	      next_pk:
		if (cert)
			rc_vfree(cert);
		cert = 0;
	}
	if (!pk) {
		plog(PLOG_PROTOERR, PLOGLOC, 0, "no matching public key\n");
	}
      done:
#if 0
	if (peer_id)
		rc_vfree(peer_id);
#endif
	return pubkey;

#if 0
      fail_nomem:
	plog(PLOG_INTERR, PLOGLOC, 0, "failed allocating memory\n");
	goto done;
#endif
}

/*
 * for each pubkey in my_pubkey
 *   find matching pubkey with id_data
 *   and return privkey
 */
rc_vchar_t *
ikev2_private_key(struct ikev2_sa *ike_sa, rc_vchar_t *id_data)
{
	struct rc_pklist *pk;
	rc_vchar_t *cert;
	rc_vchar_t *privkey = 0;

	/* TRACE((PLOGLOC, "looking for private key for id %s\n", asn1_sprint(id, id_len))); */
	for (pk = ike_sa->rmconf->ikev2->my_pubkey; pk; pk = pk->next) {
		switch (pk->ftype) {
		case RCT_FTYPE_X509PEM:
			{
				const char *pkpath = rc_vmem2str(pk->pubkey);
				/* fopen(NULL) inside eay_get_x509cert() is undefined;
				 * only pass a valid scratch path (UB, RB-03). */
				cert = (pkpath != NULL) ? eay_get_x509cert(pkpath) : NULL;
			}
			if (!cert) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "failed reading pubkey (%s)\n",
				     rc_vmem2str(pk->pubkey));
				goto done;
			}
			{
				const char *pkpath = rc_vmem2str(pk->privkey);
				/* fopen(NULL) in eay_get_pkcs1privkey() is undefined
				 * (UB, RB-03) */
				privkey = (pkpath != NULL) ? eay_get_pkcs1privkey(pkpath) : NULL;
			}
			if (!privkey)
				isakmp_log(ike_sa, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed reading private key (%s)\n",
					   rc_vmem2str(pk->privkey));
			rc_vfree(cert);
			goto done;
			break;
		case RCT_FTYPE_PKCS12:
			{
				rc_vchar_t *pk12;
				char *passphrase = 0;	/* XXX */

				{
					const char *pkpath = rc_vmem2str(pk->pubkey);
					/* fopen(NULL) in eay_get_pkcs12() is undefined
					 * (UB, RB-03) */
					pk12 = (pkpath != NULL) ? eay_get_pkcs12(pkpath) : NULL;
				}
				if (pk12) {
					cert = eay_get_pkcs12_x509cert(pk12,
								       passphrase);
					if (!cert) {
						rc_vfree(pk12);
						continue;
					}
					privkey = eay_get_pkcs12_privkey(pk12,
									 passphrase);
					rc_vfree(cert);
					rc_vfree(pk12);
					if (!privkey) {
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "failed extracting private key from PKCS#12 file (%s)\n",
						     rc_vmem2str(pk->pubkey));
						continue;
					}
					goto done;
				}
			}
			break;
		case RCT_FTYPE_ASCII:
		default:
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "unsupported public key type (%s)\n",
			     rct2str(pk->ftype));
			break;
		}
	}
      done:
	return privkey;
}
#endif

/*
 * X.509-from-wire (feature-gap P1): resolve the peer's public key from the
 * certificate actually received in the IKE_AUTH CERT payload, instead of a
 * config-file pin.  When the remote has cert_validate on and a peer cert was
 * captured, build/validate the chain against ca_file and return the leaf
 * pubkey (RSA/ECDSA ASN.1 as i2v_PUBKEY).  On any failure return NULL:
 * the caller fails AUTH closed (no fallback to a configured pubkey).
 */
rc_vchar_t *
ikev2_public_key_from_wire(struct ikev2_sa *ike_sa)
{
	struct rcf_remote *conf;
	rc_vchar_t *cert, *pubkey;
	char *capath;
	int err;

	if (!ike_sa || !ike_sa->rmconf || !ike_sa->rmconf->ikev2)
		return NULL;
	conf = ike_sa->rmconf;
	if (ikev2_cert_validate(conf) != RCT_BOOL_ON) {
		/* cert_validate off is the normal default: not an error, just
		 * means this remote is on the historical config-pin path. */
		return NULL;
	}
	if (!ike_sa->peer_cert) {
		/* A cert_validate-on peer that sent no CERT cannot authenticate
		 * via the wire; AUTH fails in ikev2_auth_verify.  DEBUG, not
		 * INTERR — a peer cert is optional on some auth methods. */
		TRACE((PLOGLOC,
		    "X.509-from-wire: no peer cert captured from wire\n"));
		return NULL;
	}

	cert = ike_sa->peer_cert;

	/* Chain-build + trust validation against the configured CA.
	 * STRICT: a self-signed or invalid-CA leaf must NOT pass — the lenient
	 * cb_check_cert forces ok=1 for DEPTH_ZERO_SELF_SIGNED_CERT/INVALID_CA,
	 * which would silently trust any self-signed peer cert.  eay_check_x509cert_strict
	 * uses OpenSSL's default verify callback.  ca_file may be a PEM file or
	 * a hashed-cert directory; NULL (only with cert_trust_system on) uses
	 * the OS default CA store. */
	capath = ikev2_ca_file(conf) ?
	    rc_vmem2str(ikev2_ca_file(conf)) : NULL;
	if (!capath && ikev2_cert_trust_system(conf) != RCT_BOOL_ON) {
		/* config load refuses this; fail closed if reached anyway */
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "X.509-from-wire: no ca_file and cert_trust_system off; "
		     "refusing to validate against the OS CA store\n");
		return NULL;
	}
	/* L2: extra CERT payloads are an untrusted intermediate pool only
	 * with cert_intermediates on (default off: the leaf must be issued
	 * directly by ca_file).  Scope: chain + signature + validity only;
	 * no EKU/keyUsage policy and no CRL/OCSP check is applied. */
	if (ikev2_cert_intermediates(conf) == RCT_BOOL_ON)
		err = eay_check_x509cert_strict(cert, ike_sa->peer_cert_extra,
		    ike_sa->peer_cert_nextra, capath);
	else
		err = eay_check_x509cert_strict(cert, NULL, 0, capath);
	if (err) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "X.509-from-wire: peer cert failed STRICT chain validation (%s)\n",
		     capath ? capath : "default CA paths");
		return NULL;
	}
	TRACE((PLOGLOC,
	    "X.509-from-wire: peer cert validated against %s\n",
	    capath ? capath : "default CA paths"));

	pubkey = eay_get_x509_pubkey(cert, &ike_sa->due_time);
	if (!pubkey) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "X.509-from-wire: failed extracting peer pubkey from wire cert\n");
		return NULL;
	}
	return pubkey;
}

/*
 * RFC 4945 identity binding: when cert_validate is on and the peer's AUTH
 * was verified against a chain-validated wire certificate, the certificate
 * identity must match the identity the peer ASSERTED in its ID payload
 * (IDi when verifying the initiator, IDr otherwise) — otherwise a peer with
 * a valid chain for a DIFFERENT identity could substitute.  Checks the
 * leaf's SAN-DNS (a certificate wildcard only with allow_wildcard_cert on)
 * then the subject CN (only with cert_cn_fallback on, for a cert with no
 * SAN at all), or the
 * SAN-iPAddress for an asserted IP identity.  Returns 0 on a match; -1 on a
 * mismatch, a missing/malformed asserted identity, or an identity type we
 * cannot bind (FAIL CLOSED whenever cert_validate is on and a wire cert is
 * present).  (RFC 7296 §2.16 AUTH proves possession of the private key; this
 * binds that identity to the IKE-level peer policy.)  The peers_id allowlist
 * remains a separate gate (ikev2_peer_id_ok).
 */

/*
 * RFC 4945 / RFC 6125 FQDN identity match.  cert is the NUL-terminated name
 * PRESENTED in the certificate (SAN-DNS or CN); asserted/asserted_len is the
 * identity the peer ASSERTED in IDi/IDr (raw bytes, not NUL-terminated).
 *
 * The wildcard, if any, lives ONLY in the certificate (RFC 6125 s6.4.3: the
 * presented identifier is the pattern, the reference identifier is a plain
 * name).  An asserted identity containing '*' or a NUL never matches: a
 * peer must not be able to claim "*.example.com" and have it bound to its
 * own "x.example.com" certificate.  A certificate wildcard "*.suffix"
 * matches exactly one non-empty leftmost label, only when allow_wildcard is
 * set, and only when suffix has at least two labels (no "*.com").  Any other
 * '*' in the certificate name never matches.  Otherwise: exact,
 * case-insensitive, equal length.  Returns 1 on match, 0 otherwise.
 */
int
fqdn_id_match(const char *cert, const char *asserted, size_t asserted_len,
	      int allow_wildcard)
{
	size_t cert_len;

	if (!cert || !asserted || asserted_len == 0)
		return 0;
	if (memchr(asserted, '*', asserted_len) != NULL ||
	    memchr(asserted, '\0', asserted_len) != NULL)
		return 0;	/* asserted IDs are names, never patterns */
	cert_len = strlen(cert);
	if (cert_len >= 2 && cert[0] == '*' && cert[1] == '.') {
		const char *suffix = cert + 2;
		size_t suffix_len = cert_len - 2;
		const char *dot;

		if (!allow_wildcard)
			return 0;
		if (suffix_len == 0 || memchr(suffix, '*', suffix_len) ||
		    memchr(suffix, '.', suffix_len) == NULL)
			return 0;	/* "*.com" or a second '*' */
		dot = memchr(asserted, '.', asserted_len);
		if (dot == NULL || dot == asserted)
			return 0;	/* no / empty leftmost label */
		if (asserted_len - (size_t)(dot - asserted) - 1 != suffix_len)
			return 0;	/* exactly one leftmost label */
		return strncasecmp(dot + 1, suffix, suffix_len) == 0;
	}
	if (memchr(cert, '*', cert_len) != NULL)
		return 0;	/* partial / non-leftmost wildcard: never */
	if (cert_len != asserted_len)
		return 0;
	return strncasecmp(cert, asserted, asserted_len) == 0;
}
/*
 * RFC 4945 identity binding: when cert_validate is on and the peer's AUTH
 * was verified against a chain-validated wire certificate, the certificate
 * identity must correspond to the identity the peer ASSERTED in its ID
 * payload (IDi when i_to_r, IDr otherwise) — otherwise a peer could assert
 * one allowed identity while presenting a cert for a DIFFERENT allowed
 * identity (the cert-SAN vs asserted-ID confusion).  The peers_id allowlist
 * constraint is enforced separately by ikev2_peer_id_ok; this function binds
 * the cert to the exact asserted identity.  Returns 0 on a match, non-zero
 * on a mismatch.  (RFC 7296 §2.16 AUTH proves possession of the private key;
 * this binds that identity to the IKE-level peer policy.)
 */
int
ikev2_wire_cert_id_ok(struct ikev2_sa *ike_sa, int i_to_r)
{
	rc_vchar_t *cert;
	rc_vchar_t *asserted = NULL;
	rc_type asserted_type;
	const char *asserted_data = NULL;
	size_t asserted_len = 0;
	char *alt;
	int type, pos;

	if (!ike_sa || !ike_sa->rmconf || !ike_sa->rmconf->ikev2 ||
	    ikev2_cert_validate(ike_sa->rmconf) != RCT_BOOL_ON)
		return 0;	/* not enforced: cert_validate off */
	if (!ike_sa->peer_cert)
		return 0;	/* no wire cert to bind (PKCS7/other auth) */

	cert = ike_sa->peer_cert;
	/* The asserted peer identity is IDi when verifying the initiator
	 * (i_to_r) and IDr otherwise.  When the peer's AUTH was verified
	 * against a config key (no wire cert / PSK) this is a no-op above. */
	if (i_to_r) {
		asserted = ike_sa->id_i;
		asserted_type = ike_sa->id_i_type;
	} else {
		asserted = ike_sa->id_r;
		asserted_type = ike_sa->id_r_type;
	}
	if (!asserted || !asserted->v || asserted->l == 0)
		goto mismatch;	/* no asserted identity to bind — fail closed */
	/* The stored asserted ID (sa->id_i/id_r) is the ID payload after the
	 * IKE header — which still carries the id_type + reserved fields that
	 * form the AUTH input and the peers_id compare.  The actual identity
	 * value (FQDN bytes / IP octets) is past the ikev2payl_ident_h. */
	if (asserted->l <= (size_t)sizeof(struct ikev2payl_ident_h))
		goto mismatch;	/* no identity data — fail closed */
	asserted_data = (const char *)asserted->v +
	    sizeof(struct ikev2payl_ident_h);
	asserted_len = asserted->l - sizeof(struct ikev2payl_ident_h);

	if (asserted_type == RCT_IDT_FQDN) {
		/* match against SAN-DNS (RFC 4945 §5.2a / RFC 6125), then the
		 * subject CN as a fallback for certs identified only by CN.
		 * Length-bound the compare against the asserted ID value. */
		int saw_san = 0;
		int wild = ikev2_allow_wildcard_cert(ike_sa->rmconf) ==
		    RCT_BOOL_ON;

		if (memchr(asserted_data, '*', asserted_len) != NULL) {
			plog(PLOG_PROTOERR, PLOGLOC, 0,
			     "X.509-from-wire: asserted FQDN identity contains "
			     "'*'; an ID payload is a name, not a pattern\n");
			goto mismatch;
		}
		for (pos = 1;; pos++) {
			alt = NULL; type = GENT_OTHERNAME;
			if (eay_get_x509subjectaltname(cert, &alt, &type,
						       pos) != 0)
				break;
			saw_san = 1;
			if (type == GENT_DNS && alt &&
			    fqdn_id_match(alt, asserted_data,
					  asserted_len, wild)) {
				TRACE((PLOGLOC,
				    "X.509-from-wire: cert SAN-DNS %s matches asserted IDi/IDr\n",
				    alt));
				racoon_free(alt);
				return 0;
			}
			if (alt)
				racoon_free(alt);
		}
		/* subject CN only when no SAN at all AND the operator opted
		 * in (cert_cn_fallback on; RFC 9525 removed CN-ID) */
		if (saw_san ||
		    ikev2_cert_cn_fallback(ike_sa->rmconf) != RCT_BOOL_ON)
			goto mismatch;
		alt = eay_get_x509subject_cn(cert);
		if (alt &&
		    fqdn_id_match(alt, asserted_data, asserted_len, wild)) {
			TRACE((PLOGLOC,
			    "X.509-from-wire: cert subject CN %s matches asserted IDi/IDr\n",
			    alt));
			free(alt);
			return 0;
		}
		free(alt);
		goto mismatch;
	} else if (asserted_type == RCT_IDT_IPADDR) {
		/* The asserted ID payload carries the address as RAW octets
		 * (4 for IPv4, 16 for IPv6).  The SAN-iPAddress is compared as
		 * a presentation string, so format the asserted octets to a
		 * presentation string first, then length-bound compare against
		 * each SAN-iPAddress. */
		char ipbuf[INET6_ADDRSTRLEN];
		int fam = asserted_len == 4 ? AF_INET :
		    (asserted_len == 16 ? AF_INET6 : AF_UNSPEC);
		if (fam == AF_UNSPEC ||
		    inet_ntop(fam, asserted_data, ipbuf,
			      sizeof(ipbuf)) == NULL) {
			/* malformed asserted IP identity; cannot bind —
			 * fail closed */
			goto mismatch;
		}
		for (pos = 1;; pos++) {
			alt = eay_get_x509subjectipaddr(cert, pos);
			if (!alt)
				break;
			if (strcmp(alt, ipbuf) == 0) {
				TRACE((PLOGLOC,
				    "X.509-from-wire: cert SAN-iPAddress %s matches asserted IDi/IDr\n",
				    alt));
				racoon_free(alt);
				return 0;
			}
			racoon_free(alt);
		}
		goto mismatch;
	}
	/* Non-FQDN / non-IP asserted identity: nothing to bind the cert
	 * SAN/CN against (e.g. KEY_ID / unknown type).  Fail closed — a
	 * chain-validated wire cert whose identity we cannot bind to the
	 * asserted ID must not be accepted unbound.  (verify_id / the
	 * peers_id allowlist are NOT a complete backstop: ikev2_peer_id_ok
	 * is skipped on the rm_index==0 default-clause path.) */
	goto mismatch;
mismatch:
	/* Print the actual asserted identity VALUE (past the id_h), not the
	 * raw id_type/reserved bytes that head asserted->v — those contain a
	 * NUL in the reserved field so %.*s would print nothing useful. */
	plog(PLOG_PROTOERR, PLOGLOC, 0,
	     "X.509-from-wire: peer cert identity does not match asserted ID "
	     "(RFC 4945; asserted %s type %d val \"%.*s\")\n",
	     i_to_r ? "IDi" : "IDr", (int)asserted_type,
	     (int)asserted_len, asserted_data ? asserted_data : "");
	return -1;
}
rc_vchar_t *
ikev2_pre_shared_key(struct ikev2_sa *ike_sa)
{
	const char *path = 0;
	rc_vchar_t *retbuf = 0;

	if (ike_sa->rmconf &&
	    ike_sa->rmconf->ikev2 &&
	    ike_sa->rmconf->ikev2->pre_shared_key)
		path = rc_vmem2str(ike_sa->rmconf->ikev2->pre_shared_key);
	/* else if default? */

	if (!path)
		return 0;

	plog(PLOG_DEBUG, PLOGLOC, NULL, "pskey path: %s\n", path);

	retbuf = rcf_readfile(path, PLOGLOC, 1);

	return retbuf;
}

/*
 * find remote_info by sockaddr
 */
struct rcf_remote *
ikev1_conf_find(struct sockaddr *addr)
{
	struct rcf_remote *peer_conf;

	if (rcf_get_remotebyaddr(addr, RCT_KMP_IKEV1, &peer_conf) != 0) {
		return 0;
	}
	return peer_conf;
}

struct rcf_remote *
ikev2_conf_find(struct sockaddr *addr)
{
	struct rcf_remote *peer_conf;

	if (rcf_get_remotebyaddr(addr, RCT_KMP_IKEV2, &peer_conf) != 0) {
		/* isakmp_log(0, 0, 0, 0, PLOG_PROTOERR, PLOGLOC,
		    "failure in finding configuration for remote host\n"); */
		return 0;
	}
	return peer_conf;
}

#ifdef IKEV1
static rc_type
ikev1_id_to_rc(unsigned int id_type)
{
	switch (id_type) {
	case IPSECDOI_ID_IPV4_ADDR:
		return RCT_IDT_IPADDR;
	case IPSECDOI_ID_FQDN:
		return RCT_IDT_FQDN;
	case IPSECDOI_ID_USER_FQDN:
		return RCT_IDT_USER_FQDN;
	case IPSECDOI_ID_IPV6_ADDR:
		return RCT_IDT_IPADDR;
	case IPSECDOI_ID_KEY_ID:
		return RCT_IDT_KEYID;
	case IPSECDOI_ID_DER_ASN1_DN:
		return RCT_IDT_X509_SUBJECT;
	case IPSECDOI_ID_DER_ASN1_GN:
		return 0;	/* ??? */
	default:
		return 0;	/* ??? */
	}
}
#endif

static rc_type
ikev2_id_to_rc(unsigned int id_type)
{
	switch (id_type) {
	case IKEV2_ID_IPV4_ADDR:
		return RCT_IDT_IPADDR;
	case IKEV2_ID_FQDN:
		return RCT_IDT_FQDN;
	case IKEV2_ID_RFC822_ADDR:
		return RCT_IDT_USER_FQDN;
	case IKEV2_ID_IPV6_ADDR:
		return RCT_IDT_IPADDR;
	case IKEV2_ID_KEY_ID:
		return RCT_IDT_KEYID;
	case IKEV2_ID_DER_ASN1_DN:
		return RCT_IDT_X509_SUBJECT;
	case IKEV2_ID_DER_ASN1_GN:
		return 0;	/* ??? */
	default:
		return 0;	/* ??? */
	}
}

/*
 * convert numeric notation of IP address into binary representation
 * returns rc_vchar_t* if successful, 0 if fails
 * assigns address family into *af if af is not NULL
 */
static rc_vchar_t *
ike_aton(rc_vchar_t *s, int *af)
{
	const char *nodename;
	struct addrinfo hint;
	struct addrinfo *info;
	struct addrinfo *p;
	int err;
	uint8_t *a;
	size_t alen;
	rc_vchar_t *data = 0;

	nodename = rc_vmem2str(s);	/* value in ring buf; no need to free here */
	if (!nodename)
		return 0;
	hint.ai_flags = AI_NUMERICHOST;
	hint.ai_family = PF_UNSPEC;
	hint.ai_socktype = SOCK_DGRAM;
	hint.ai_protocol = IPPROTO_UDP;
	hint.ai_addrlen = 0;
	hint.ai_canonname = 0;
	hint.ai_addr = 0;
	hint.ai_next = 0;
	err = getaddrinfo(nodename, NULL, &hint, &info);
	if (err) {
		isakmp_log(0, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "getaddrinfo(%s): %s\n",
			   nodename, gai_strerror(err));
		return 0;
	} else if (info == 0) {
		isakmp_log(0, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "getaddrinfo(%s) returned null list\n",
			   nodename);
		return 0;
	}
	for (p = info; p; p = p->ai_next) {
		if (p->ai_addr) {
			switch (SOCKADDR_FAMILY(p->ai_addr)) {
			case AF_INET:
				a = (uint8_t *)&((struct sockaddr_in *)p->ai_addr)->sin_addr;
				alen = sizeof(struct in_addr);
				break;
		case AF_INET6:
			a = (uint8_t *)&((struct sockaddr_in6 *)p->ai_addr)->sin6_addr;
			alen = sizeof(struct in6_addr);
			break;
			default:
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTWARN, PLOGLOC,
					   "ignoring unsupported address (family %d) returned by getaddrinfo(%s)\n",
					   SOCKADDR_FAMILY(p->ai_addr),
					   nodename);
				continue;
			}
			data = rc_vnew(a, alen);
			if (!data)
				goto fail_nomem;
			if (af)
				*af = SOCKADDR_FAMILY(p->ai_addr);
			if (p->ai_next) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTWARN, PLOGLOC,
					   "ignoring extraneous values returned by getaddrinfo(%s)\n",
					   nodename);
			}
			break;
		}
	}
      fail_nomem:
	freeaddrinfo(info);
	return data;
}

/*
 * convert config identifier to IKE data
 * (data is ID payload content, excluding ID payload header)
 * identifier type codes are common between IKEv1 (IPSEC DOI) and IKEv2
 */
rc_vchar_t *
ike_identifier_data(struct rc_idlist *id, int *id_type)
{
	rc_vchar_t *data = 0;

	if (!id)
		return 0;
	assert(id_type != 0);

	switch (id->idtype) {
	case RCT_IDT_IPADDR:
		/* convert numeric address string into binary */
		{
			int af;

			data = ike_aton(id->id, &af);
			if (!data)
				return 0;
			switch (af) {
			case AF_INET:
				*id_type = IKEV2_ID_IPV4_ADDR;
				break;
		case AF_INET6:
			*id_type = IKEV2_ID_IPV6_ADDR;
			break;
		default:	/* shouldn't happen: addrbuf must be 0 */
				rc_vfree(data);
				return 0;
			}
		}
		break;

	case RCT_IDT_USER_FQDN:
		*id_type = IKEV2_ID_RFC822_ADDR;
		data = rc_vdup(id->id);
		break;
	case RCT_IDT_FQDN:
		*id_type = IKEV2_ID_FQDN;
		data = rc_vdup(id->id);
		break;

	case RCT_IDT_KEYID:
		*id_type = IKEV2_ID_KEY_ID;
		if (id->idqual == RCT_IDQ_TAG)
			data = rc_vdup(id->id);
		else {
			/* read file */
			const char *filename;

			filename = rc_vmem2str(id->id);
			if (!filename) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed obtaining filename string\n");
				return 0;
			}
			data = rcf_readfile(filename, PLOGLOC, 0);
			if (!data)
				return 0;	/* rcf_readfile() spits error messages */
		}
		break;

#ifdef HAVE_SIGNING_C
	case RCT_IDT_X509_SUBJECT:
		/* read cert from file and extract subjectName */
		{
			const char *filename;
			int err;
			rc_vchar_t *cert;

			filename = rc_vmem2str(id->id);
			if (!filename) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed obtaining filename string\n");
				return 0;
			}
			err = rc_safefile(filename, FALSE);
			if (err == -1) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed accessing file %s: %s\n",
					   filename, strerror(errno));
				return 0;
			} else if (err != 0) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "file %s is not safe, code %d: %s\n",
					   filename, err,
					   rc_safefile_strerror(err));
				return 0;
			}
			cert = eay_get_x509cert(filename);
			if (!cert) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed reading cert (%s)\n",
					   filename);
				return 0;
			}
			data = eay_get_x509asn1subjectname(cert);
			rc_vfree(cert);
			if (!data) {
				isakmp_log(0, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "failed obtaining subjectName from cert (%s)\n",
					   filename);
				return 0;
			}
			*id_type = IKEV2_ID_DER_ASN1_DN;
		}
		break;
#endif

	default:
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "unsupported identifier type (%s)\n", rct2str(id->idtype));
		return 0;
	}

	return data;
}

/*
 * compare id (type id_type, value id_val) with idlist entry id
 * returns 0 if equal, non-0 otherwise
 *
 * rc_type	id_val
 * -------------------
 * USER_FQDN	string
 * FQDN		string
 * IPADDR	binary representation
 * KEY_ID	arbitrary octets
 * X509_SUBJECT	DER binary representation
 */
int
ike_compare_id(rc_type rc_id_type, rc_vchar_t *id_val, struct rc_idlist *id)
{
	rc_vchar_t *data;
	int cmp;
	int dummy;

	if (rc_id_type != id->idtype)
		return -1;

	/*
	 * IP_ANY / IP_RW (historic racoon2 synonym, deprecated alias) match
	 * ANY presented peer ID-IPv4/IPv6 address.  This MUST be side-effect
	 * free: the config's rc_idlist entry is the GLOBAL remote's peers_id
	 * (reached pre-AUTH via rcf_get_remotebypeersid), so rewriting id->id
	 * to the peer-asserted address here (the old pin behaviour) let one
	 * unauthenticated peer poison the wildcard remote and break every
	 * other road-warrior until reload (RFC 4301 s4.4.3 PAD match must not
	 * mutate config; RFC 7296 s2.15 ID is not trusted before AUTH).
	 * Match iff the presented value is a plausible IPv4/IPv6 address.
	 */
	if (rc_id_type == RCT_IDT_IPADDR && id->id != NULL &&
	    ((id->id->l == 6 && memcmp(id->id->v, "IP_ANY", 6) == 0) ||
	     (id->id->l == 5 && memcmp(id->id->v, "IP_RW", 5) == 0)))
		return (id_val && (id_val->l == sizeof(struct in_addr) ||
				   id_val->l == sizeof(struct in6_addr))) ? 0 : -1;

	data = ike_identifier_data(id, &dummy);
	if (!data)
		return -1;

	switch (rc_id_type) {
	case RCT_IDT_USER_FQDN:
	case RCT_IDT_FQDN:
	case RCT_IDT_IPADDR:
	case RCT_IDT_KEYID:
		cmp = rc_vmemcmp(data, id_val);
		rc_vfree(data);
		return cmp;

	case RCT_IDT_X509_SUBJECT:
#ifndef HAVE_SIGNING_C
		return -1;
#else
		cmp = eay_cmp_asn1dn(data, id_val);	/* ??? can I use rc_vmemcmp()? */
		rc_vfree(data);
		return cmp;
#endif
		break;

	default:
		return -1;
	}
}

rc_vchar_t *
ikev1_id2rct_id(rc_vchar_t *id_p, rc_type *type)
{
#ifdef IKEV1
	struct ipsecdoi_id_b *id_b = (struct ipsecdoi_id_b *)id_p->v;
	rc_vchar_t *idbuf = 0;
	int id_len;
	rc_type rc_id_type = 0;

	id_len = id_p->l - sizeof(*id_b);

	switch (id_b->type) {
	case IPSECDOI_ID_FQDN:
	case IPSECDOI_ID_USER_FQDN:
	case IPSECDOI_ID_KEY_ID:
	case IPSECDOI_ID_DER_ASN1_DN:
	case IPSECDOI_ID_IPV4_ADDR:
	case IPSECDOI_ID_IPV6_ADDR:
		rc_id_type = ikev1_id_to_rc(id_b->type);
		idbuf = rc_vnew((uint8_t *)(id_b + 1), id_len);
		break;

	case IPSECDOI_ID_DER_ASN1_GN:
	default:
		isakmp_log(0, 0, 0, 0,
			   PLOG_PROTOERR, PLOGLOC,
			   "peer id (type %d) is unsupported\n",
			   id_b->type);
		*type = 0;
		return 0;
	}

	*type = rc_id_type;
	return idbuf;
#else
	*type = 0;
	return 0;
#endif
}

rc_vchar_t *
ikev2_id2rct_id(struct ikev2_payload_header *payl, rc_type *type)
{
	struct ikev2payl_ident *id = (struct ikev2payl_ident *)payl;
	rc_vchar_t *idbuf = 0;
	int id_len;
	rc_type rc_id_type = 0;

	id_len = get_payload_length(id) - sizeof(struct ikev2payl_ident);

	switch (id->id_h.id_type) {
	case IKEV2_ID_RFC822_ADDR:
	case IKEV2_ID_FQDN:
	case IKEV2_ID_KEY_ID:
	case IKEV2_ID_DER_ASN1_DN:
	case IKEV2_ID_IPV4_ADDR:
	case IKEV2_ID_IPV6_ADDR:
		rc_id_type = ikev2_id_to_rc(id->id_h.id_type);
		idbuf = rc_vnew((uint8_t *)(id + 1), id_len);
		break;

	case IKEV2_ID_DER_ASN1_GN:
	default:
		isakmp_log(0, 0, 0, 0,
			   PLOG_PROTOERR, PLOGLOC,
			   "peer id (type %d) is unsupported\n",
			   id->id_h.id_type);
		*type = 0;
		return 0;
		break;
	}

	*type = rc_id_type;
	return idbuf;
}

static void
ike_hexdump(char *buf, size_t bufsiz, uint8_t *data, size_t datalen)
{
	char *bufptr;
	size_t buflen;

	bufptr = buf;
	buflen = bufsiz;
	bufptr[0] = '\0';
	while (datalen > 0) {
		if (buflen < 3 || (buflen <= 4 && datalen > 1)) {
			strlcpy(bufptr, "...", buflen);
			break;
		}
		snprintf(bufptr, buflen, "%02x", *data);
		++data;
		--datalen;
		buflen -= 2;
		bufptr += 2;
	}
}

const char *
ike_id_str(rc_type rc_id_type, rc_vchar_t *id_data)
{
	switch (rc_id_type) {
	case RCT_IDT_USER_FQDN:
	case RCT_IDT_FQDN:
		return rc_vmem2str(id_data);
		break;

	case RCT_IDT_IPADDR:
		{
			struct sockaddr_storage ss;

			if (id_data->l == sizeof(struct in_addr)) {
				memset(&ss, 0, sizeof(struct sockaddr_in));
				SOCKADDR_FAMILY(&ss) = AF_INET;
				SET_SOCKADDR_LEN(&ss,
						 sizeof(struct sockaddr_in));
				memcpy(&((struct sockaddr_in *)&ss)->sin_addr,
				       id_data->v, sizeof(struct in_addr));
			} else if (id_data->l == sizeof(struct in6_addr)) {
				memset(&ss, 0, sizeof(struct sockaddr_in6));
				SOCKADDR_FAMILY(&ss) = AF_INET6;
				SET_SOCKADDR_LEN(&ss,
						 sizeof(struct sockaddr_in6));
				memcpy(&((struct sockaddr_in6 *)&ss)->sin6_addr,
				       id_data->v, sizeof(struct in6_addr));
			} else {
				return "(unknown format)";
			}
			return rcs_sa2str_wop((struct sockaddr *)&ss);
		}
		break;

	case RCT_IDT_KEYID:
	case RCT_IDT_X509_SUBJECT:
	default:
		{
			rc_vchar_t *lbuf;

			lbuf = rbuf_getlb();
			ike_hexdump(lbuf->v, lbuf->l, (uint8_t *)id_data->v, id_data->l);
			return lbuf->v;
		}
		break;
	}
}

#ifdef DEBUG
void
ikev2_id_dump(const char *msg, struct ikev2_payload_header *id_p)
{
	rc_type		rc_id_type;
	rc_vchar_t	*idbuf;

	idbuf = ikev2_id2rct_id(id_p, &rc_id_type);
	if (rc_id_type == 0) {
		rc_vchar_t *lbuf;

		TRACE((PLOGLOC, "unknown ID type"));
		lbuf = rbuf_getlb();
		ike_hexdump(lbuf->v, lbuf->l,
			    (uint8_t *)(id_p + 1), get_payload_data_length(id_p));
		TRACE((PLOGLOC, "%s\n", lbuf->s));
	} else {
		TRACE((PLOGLOC, "%s: %s\n",
		       msg, ike_id_str(rc_id_type, idbuf)));
	}
}
#endif

struct rcf_remote *
ikev1_conf_find_by_id(rc_vchar_t *id_p)
{
	rc_type rc_id_type;
	rc_vchar_t *idbuf = 0;
	struct rcf_remote *result = 0;

	idbuf = ikev1_id2rct_id(id_p, &rc_id_type);
	if (!rc_id_type)
		goto end;

	(void)rcf_get_remotebypeersid(rc_id_type, idbuf, RCT_KMP_IKEV1,
				      ike_compare_id, &result);

      end:
	if (idbuf)
		rc_vfree(idbuf);
	return result;
}

struct rcf_remote *
ikev2_conf_find_by_id(struct ikev2_payload_header *payl)
{
	rc_type rc_id_type;
	rc_vchar_t *idbuf = 0;
	struct rcf_remote *result = 0;

	idbuf = ikev2_id2rct_id(payl, &rc_id_type);
	if (!idbuf)
		goto end;

	(void)rcf_get_remotebypeersid(rc_id_type, idbuf, RCT_KMP_IKEV2,
				      ike_compare_id, &result);

      end:
	if (idbuf)
		rc_vfree(idbuf);
	return result;
}

/*
 * How the responder find the appropriate traffic selector
 *
 * Let a TS be a sequence {TSi} for i=0..N-1
 * where TSi is a tuple of {addrrange, {proto or ANYPROTO}, portrange}
 *
 * requirements from the draft:
 *
 * 1. single range (N=1)
 *      if TS0 is acceptable
 *      then
 *        choose TS0
 *      else if policy is a subset of TS0
 *         best guess
 *         or reject with SINGLE_PAIR_REQUIRED
 *      else fail
 *
 * ?.
 *    if responder's policy contains multiple smaller ranges
 *      and all encompassed by TS
 *      and policy being that each of those ranges should be sent over differnt SA
 *    then
 *      best guess
 *        or reject with SINGLE_PAIR_REQUIRED
 *    else ...
 *
 * 2. specific+range (N>1?)
 *      if TS0 is specific and TS0 is a subset of TS1
 *      then
 *        if TS1 is acceptable
 *        then choose TS1
 *        else if TS0 is acceptable
 *        then
 *          MUST narrow to a subset that includes TS0
 *        else fail
 *      else .... {case 3}
 *
 * 3. generic range (N>0)
 *      choose a subset of traffic
 *      if more than one subset is acceptable but union is not
 *      then
 *        MUST accept some subset
 *        MAY include  ADDITIONAL_TS_POSSIBLE
 *      else if one subset is acceptable
 *      then choose it
 *      else fail
 */

/*
 * strategy for racoon2:
 *
 * handle these cases:
 * 1.  ranges
 * 2.  specific+ranges
 *
 * if TS payload starts with a specific TS, and it is covered by my selector,
 * or if TS payload does not start with a specific TS
 * then
 *   see if one of ranges contain my selector, so that it can be narrowed
 *
 * the TS payload which the responder returns to initiator is always
 * generated from configuration selector.
 *
 * SINGLE_PAIR_REQUIRED or ADDITIONAL_TS_POSSIBLE are never generated.
 */

int
addr_prefixlen(struct rc_addrlist *addr)
{
	int prefixlen;

	prefixlen = addr->prefixlen;
	return prefixlen;
}

static int compare_bits(uint8_t *, uint8_t *, int) GCC_ATTRIBUTE((unused));

static int
compare_bits(uint8_t *a, uint8_t *b, int bitlen)
{
	const int CHARBITS = 8;

	for (; bitlen > 0; a++, b++, bitlen -= CHARBITS) {
		if (bitlen < CHARBITS) {
			return ((*a ^ *b) & (~0U << (CHARBITS - bitlen))) == 0
				? TRUE : FALSE;
		}
		if ((*a ^ *b) != 0)
			return FALSE;
	}
	return TRUE;
}

static int
sockaddr_in_compare_with_prefix(struct sockaddr_in *addr,
				struct sockaddr_in *netaddr,
				int prefixlen)
{
	if (prefixlen == 0)
		return TRUE;
	if ((ntohl(addr->sin_addr.s_addr ^ netaddr->sin_addr.s_addr)
	     & (~0U << (32 - prefixlen))) == 0)
		return TRUE;
	return FALSE;
}

static int
sockaddr_in6_compare_with_prefix(struct sockaddr_in6 *addr,
				 struct sockaddr_in6 *netaddr,
				 int prefixlen)
{
	return compare_bits(&addr->sin6_addr.s6_addr[0],
			    &netaddr->sin6_addr.s6_addr[0], prefixlen);
}

static int
sockaddr_compare_with_prefix(struct sockaddr *addr,
			     struct sockaddr *netaddr,
			     int prefixlen)
{
	if (addr->sa_family != netaddr->sa_family)
		return FALSE;
	switch (addr->sa_family) {
	case AF_INET:
		return sockaddr_in_compare_with_prefix((struct sockaddr_in *)addr,
						       (struct sockaddr_in *)netaddr,
						       prefixlen);
		break;
	case AF_INET6:
		return sockaddr_in6_compare_with_prefix((struct sockaddr_in6 *)addr,
							(struct sockaddr_in6 *)netaddr,
							prefixlen);
		break;
	default:
		isakmp_log(0, 0, 0, 0,
			   PLOG_INTERR, PLOGLOC,
			   "unsupported address family (%d)\n",
			   addr->sa_family);
		return FALSE;
		break;
	}
}

/*
 * returns TRUE if matches, FALSE otherwise
 */
static int
match_addr_ipv4(struct sockaddr *addr, int prefixlen,
		uint8_t *start_addr, uint8_t *end_addr)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)addr;
	uint32_t a, s, e;
	uint32_t bits;

	if (sin->sin_family != AF_INET)
		return FALSE;
	a = ntohl(sin->sin_addr.s_addr);
	s = get_uint32(start_addr);
	e = get_uint32(end_addr);
	if (prefixlen == 0)
		bits = 0xFFFFFFFFu;
	else
		bits = ((uint32_t)1 << (32 - prefixlen)) - 1;
	return (s == (a & ~bits) && (a | bits) == e);
}

static int
match_addr_ipv6(struct sockaddr *addr, int prefixlen,
		uint8_t *start_addr, uint8_t *end_addr)
{
	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
	uint8_t *a, *s, *e;
	int i;
	unsigned int bits;
	const int BITS = 8;	/* CHAR_BITS; */

	if (sin6->sin6_family != AF_INET6)
		return FALSE;
	a = (uint8_t *)&sin6->sin6_addr;
	s = start_addr;
	e = end_addr;
	for (i = 0; (size_t)i < sizeof(struct in6_addr); ++i) {
		if (prefixlen >= BITS * (i + 1)) {
			bits = 0xFF;
		} else if (prefixlen > BITS * i) {
			bits = 0xFF & (~0U << (BITS * (i + 1) - prefixlen));
		} else {
			bits = 0;
		}
		if ((a[i] & bits) == s[i] && (a[i] | (~bits & 0xff)) == e[i])
			continue;
		return FALSE;
	}
	return TRUE;
}

static int addr_match(int, struct sockaddr *, int, uint8_t *, uint8_t *)
	GCC_ATTRIBUTE((unused));

static int
addr_match(int type, struct sockaddr *addr, int prefixlen,
	   uint8_t *start_addr, uint8_t *end_addr)
{
	switch (type) {
	case IKEV2_TS_IPV4_ADDR_RANGE:
		return match_addr_ipv4(addr, prefixlen, start_addr, end_addr);
	case IKEV2_TS_IPV6_ADDR_RANGE:
		return match_addr_ipv6(addr, prefixlen, start_addr, end_addr);
	default:
		return FALSE;
	}
}

static uint
sockaddr_port(struct sockaddr *addr)
{
	switch (SOCKADDR_FAMILY(addr)) {
	case AF_INET:
		return ntohs(((struct sockaddr_in *)addr)->sin_port);
	case AF_INET6:
		return ntohs(((struct sockaddr_in6 *)addr)->sin6_port);
	default:
		return -1;	/* shouldn't happen */
	}
}

/*
 * returns TRUE if the traffic selector is non-ambiguous
 */
static int ts_is_specific(struct ikev2_traffic_selector *ts);

static int
ts_is_specific(struct ikev2_traffic_selector *ts)
{
	unsigned int sport, eport;
	uint8_t *saddr, *eaddr;
	unsigned int addrsiz;

	sport = get_uint16(&ts->start_port);
	eport = get_uint16(&ts->end_port);

	switch (ts->protocol_id) {
	case IKEV2_TS_PROTO_ANY:
		return FALSE;
	case IPPROTO_TCP:
	case IPPROTO_UDP:
	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6:
	case IPPROTO_SCTP:
	case IPPROTO_MH:
		if (sport != eport)
			return FALSE;
		break;
	default:
		if (!IKEV2_TS_PORT_IS_ANY(sport, eport))
			return FALSE;	/* ??? */
		break;
	}

	addrsiz = ikev2_ts_addr_size(ts->ts_type);
	saddr = (uint8_t *)(ts + 1);
	eaddr = saddr + addrsiz;
	if (memcmp(saddr, eaddr, addrsiz) != 0)
		return FALSE;

	return TRUE;
}

/*
 * returns TRUE if a TS0 is within TS1
 */
static int ts_within(struct ikev2_traffic_selector *,
		     struct ikev2_traffic_selector *) GCC_ATTRIBUTE((unused));

static int
ts_within(struct ikev2_traffic_selector *ts0,
	  struct ikev2_traffic_selector *ts1)
{
	uint16_t sport0, eport0, sport1, eport1;
	uint8_t *saddr0, *eaddr0, *saddr1, *eaddr1;
	unsigned int addrsiz;

	if (ts0->ts_type != ts1->ts_type)
		return FALSE;

	if (ts1->protocol_id != IKEV2_TS_PROTO_ANY
	    && ts0->protocol_id != ts1->protocol_id)
		return FALSE;

	/*
	 * saddr1 <= saddr0 && eaddr0 <= eaddr1
	 */
	addrsiz = ikev2_ts_addr_size(ts0->ts_type);
	saddr0 = (uint8_t *)(ts0 + 1);
	eaddr0 = saddr0 + addrsiz;
	saddr1 = (uint8_t *)(ts1 + 1);
	eaddr1 = saddr1 + addrsiz;
	if (!(memcmp(saddr0, saddr1, addrsiz) >= 0
	      && memcmp(eaddr0, eaddr1, addrsiz) <= 0))
		return FALSE;

	sport0 = get_uint16(&ts0->start_port);
	eport0 = get_uint16(&ts0->end_port);
	sport1 = get_uint16(&ts1->start_port);
	eport1 = get_uint16(&ts1->end_port);
	if (!(sport0 >= sport1 && eport0 <= eport1))
		return FALSE;

	return TRUE;
}

/*
 * returns TRUE if one TS range is within addr/prefix
 */
static int
ts_is_within_addr(struct ikev2_traffic_selector *ts, int proto,
		  struct sockaddr *addr, int prefixlen)
{
	uint8_t *saddr, *eaddr;
	uint8_t *addrptr;
	int addrsiz;
	int i;
	unsigned int bits;
	unsigned int sport, eport;
	unsigned int port;

	/* ts_type / sa_family */
	switch (ts->ts_type) {
	case IKEV2_TS_IPV4_ADDR_RANGE:
		if (addr->sa_family != AF_INET)
			return FALSE;
		break;
	case IKEV2_TS_IPV6_ADDR_RANGE:
		if (addr->sa_family != AF_INET6)
			return FALSE;
		break;
	default:
		return FALSE;
		break;
	}

	/* protocol_id / proto */
	if (!(proto == IKEV2_TS_PROTO_ANY ||
	      ts->protocol_id == proto))
		return FALSE;

	/* addr */
	switch (addr->sa_family) {
	case AF_INET:
		addrptr = (uint8_t *)&((struct sockaddr_in *)addr)->sin_addr;
		break;
	case AF_INET6:
		addrptr = (uint8_t *)&((struct sockaddr_in6 *)addr)->sin6_addr;
		break;
	default:		/* shouldn't happen */
		return FALSE;
		break;
	}
	addrsiz = ikev2_ts_addr_size(ts->ts_type);
	saddr = (uint8_t *)(ts + 1);
	eaddr = saddr + addrsiz;
	assert(prefixlen >= 0);
	if (prefixlen > addrsiz * CHAR_BIT)
		prefixlen = addrsiz * CHAR_BIT;
	for (i = 0; i < (prefixlen + CHAR_BIT - 1) / CHAR_BIT; ++i) {
		if (prefixlen >= CHAR_BIT * (i + 1)) {
			bits = 0xFF;
		} else if (prefixlen > CHAR_BIT * i) {
			bits = 0xFF & (~0U << (CHAR_BIT * (i + 1) - prefixlen));
		} else {
			bits = 0;
		}
		if (saddr[i] >= (addrptr[i] & bits) &&
		    eaddr[i] <= (addrptr[i] | (~bits & 0xff)))
			continue;
		return FALSE;
	}

	/* port */
	sport = get_uint16(&ts->start_port);
	eport = get_uint16(&ts->end_port);
	port = sockaddr_port(addr);
	if (!(port == 0 ||
	      (sport == port && eport == port)))
		return FALSE;

	return TRUE;

}

/*
 * returns TRUE if TS range contains addr/prefix
 */
static int
ts_contains_addr(struct ikev2_traffic_selector *ts, int proto,
		 struct sockaddr *addr, int prefixlen)
{
	uint8_t *saddr, *eaddr;
	uint8_t *addrptr;
	int addrsiz;
	int i;
	unsigned int bits;
	unsigned int sport, eport;
	unsigned int port;

	/* ts_type / sa_family */
	switch (ts->ts_type) {
	case IKEV2_TS_IPV4_ADDR_RANGE:
		if (addr->sa_family != AF_INET)
			return FALSE;
		break;
	case IKEV2_TS_IPV6_ADDR_RANGE:
		if (addr->sa_family != AF_INET6)
			return FALSE;
		break;
	default:
		return FALSE;
		break;
	}

	/* protocol_id / proto */
	if (!(ts->protocol_id == IKEV2_TS_PROTO_ANY ||
	      ts->protocol_id == proto))
		return FALSE;

	/* addr */
	switch (addr->sa_family) {
	case AF_INET:
		addrptr = (uint8_t *)&((struct sockaddr_in *)addr)->sin_addr;
		break;
	case AF_INET6:
		addrptr = (uint8_t *)&((struct sockaddr_in6 *)addr)->sin6_addr;
		break;
	default:		/* shouldn't happen */
		return FALSE;
		break;
	}
	addrsiz = ikev2_ts_addr_size(ts->ts_type);
	saddr = (uint8_t *)(ts + 1);
	eaddr = saddr + addrsiz;
	for (i = 0; i < (prefixlen + CHAR_BIT - 1) / CHAR_BIT; ++i) {
		if (prefixlen >= CHAR_BIT * (i + 1)) {
			bits = 0xFF;
		} else if (prefixlen > CHAR_BIT * i) {
			bits = 0xFF & (~0U << (CHAR_BIT * (i + 1) - prefixlen));
		} else {
			bits = 0;
		}
		if (saddr[i] <= (addrptr[i] & bits)
		    && eaddr[i] >= (addrptr[i] | (~bits & 0xff)))
			continue;
		return FALSE;
	}

	/* port */
	sport = get_uint16(&ts->start_port);
	eport = get_uint16(&ts->end_port);
	port = sockaddr_port(addr);
	if (!(sport <= port && port <= eport))
		return FALSE;

	return TRUE;

}

/*
 * see whether traffic selectors are acceptable in accord with the config
 *      compare UNION(TS[i], i = 0..N) with conf(addr, prefixlen, port, proto)
 */
static int
ts_is_matching(struct ikev2_traffic_selector *ts0, int num_ts,
	       unsigned int proto, struct sockaddr *addr, int prefixlen)
{
	int i;
	struct ikev2_traffic_selector *ts;

	/* assume ikev2_check_ts_payload() was called already */
	TRACE((PLOGLOC, "num_ts %d\n", num_ts));
	if (num_ts <= 0)
		return FALSE;

	/*
	 * if ts[0] is specific, and it is within addr/prefix
	 * or if ts[0] is not specific
	 * then see if one of ts can be narrowed
	 */
	if (!ts_is_specific(ts0) ||
	    ts_is_within_addr(ts0, proto, addr, prefixlen)) {
		for (i = 0, ts = ts0;
		     i < num_ts;
		     ++i, ts = (struct ikev2_traffic_selector *)((uint8_t *)ts +
								 get_uint16(&ts->selector_length)))
		{
			TRACE((PLOGLOC, "checking %d\n", i));
			if (ts_contains_addr(ts, proto, addr, prefixlen)) {
				/* then it can be narrowed to addr/prefix */
				TRACE((PLOGLOC,
				       "ts %d contains %s prefixlen %d\n",
				       i, rcs_sa2str(addr), prefixlen));
				return TRUE;
			}
		}
	}

	/* otherwise fail */
	TRACE((PLOGLOC, "failed\n"));
	return FALSE;
}

static int
ts_payload_is_matching(struct ikev2payl_traffic_selector *ts_payload,
		       unsigned int proto, struct sockaddr *addr, int prefixlen)
{
	return ts_is_matching((struct ikev2_traffic_selector *)(ts_payload + 1),
			      ts_payload->tsh.num_ts, proto, addr, prefixlen);
}

/*
 * returns adequate TS in vmbuf
 *
 *   currently, returning TS is created from proto/addr/prefixlen
 *   ignoring peer's TS (assuming it is checked by ts_payload_is_matching())
 */
static rc_vchar_t *
ts_match(struct ikev2payl_traffic_selector *ts, int num_ts,
	 int proto, struct sockaddr *addr, int prefixlen)
{
	uint8_t *addrptr;
	size_t addrsize;
	unsigned int port;
	rc_vchar_t *resultbuf;
	struct ikev2payl_ts_h *r_tsh;
	struct ikev2_traffic_selector *r_ts;
	uint8_t *r_saddr;
	uint8_t *r_eaddr;
	int i;

	switch (addr->sa_family) {
	case AF_INET:
		addrptr = (uint8_t *)&((struct sockaddr_in *)addr)->sin_addr.s_addr;
		addrsize = sizeof(struct in_addr);
		break;
	case AF_INET6:
		addrptr = (uint8_t *)&((struct sockaddr_in6 *)addr)->sin6_addr;
		addrsize = sizeof(struct in6_addr);
		break;
	default:
		return 0;
	}
	port = sockaddr_port(addr);

	resultbuf = rc_vmalloc(sizeof(struct ikev2payl_ts_h)
			    + sizeof(struct ikev2_traffic_selector)
			    + 2 * addrsize);
	if (!resultbuf)
		return 0;

	r_tsh = (void *)resultbuf->u;
	r_ts = (void *)(resultbuf->u + sizeof(struct ikev2payl_ts_h));
	r_saddr = (uint8_t *)(r_ts + 1);
	r_eaddr = r_saddr + addrsize;

	memset(r_tsh, 0, sizeof(struct ikev2payl_ts_h));
	r_tsh->num_ts = 1;
	switch (addr->sa_family) {
	case AF_INET:
		r_ts->ts_type = IKEV2_TS_IPV4_ADDR_RANGE;
		break;
	case AF_INET6:
		r_ts->ts_type = IKEV2_TS_IPV6_ADDR_RANGE;
		break;
	}
	r_ts->protocol_id = proto;
	put_uint16(&r_ts->selector_length,
		   sizeof(struct ikev2_traffic_selector) + 2 * addrsize);
	if (port == 0) {
		put_uint16(&r_ts->start_port, 0);
		put_uint16(&r_ts->end_port, 65535);
	} else {
		put_uint16(&r_ts->start_port, port);
		put_uint16(&r_ts->end_port, port);
	}

	for (i = 0; i < (int)addrsize; ++i) {
		unsigned int bits;
		const int BITS = CHAR_BIT;
		if (prefixlen >= BITS * (i + 1)) {
			bits = 0xFF;
		} else if (prefixlen > BITS * i) {
			bits = 0xFF & (~0U << (BITS * (i + 1) - prefixlen));
		} else {
			bits = 0;
		}
		r_saddr[i] = addrptr[i] & bits;
		r_eaddr[i] = addrptr[i] | ~bits;
	}

	return resultbuf;
}

/*
 * adds a single TS to vmbuf, if src is NULL, also creates the TS payload header
 * if fail, returns ptr, the original vmbuf
 *
 *   currently, returning TS is created from proto/addr/prefixlen
 *   ignoring peer's TS (assuming it is checked by ts_payload_is_matching())
 *
 *   This function is used when acting as a responder and it adds a matching
 *   TS to a TS payload to be sent to the initiator/peer. Currently the TS to
 *   be sent to the peer are stored in child_sa->child_param.ts_i and in
 *   child_sa->child_param.ts_r
 */
static rc_vchar_t *
ts_add_return(rc_vchar_t *ptr, int proto, struct sockaddr *addr, int prefixlen)
{
	if (!ptr)
		return ts_match(NULL, 1, proto, addr, prefixlen);
	uint8_t *addrptr;
	size_t addrsize;
	unsigned int port;
	rc_vchar_t *buf, *resultbuf;
	const void *data;
	struct ikev2_traffic_selector *r_ts;
	uint8_t *r_saddr;
	uint8_t *r_eaddr;
	int i;

	switch (addr->sa_family) {
	case AF_INET:
		addrptr = (uint8_t *)&((struct sockaddr_in *)addr)->sin_addr.s_addr;
		addrsize = sizeof(struct in_addr);
		break;
	case AF_INET6:
		addrptr = (uint8_t *)&((struct sockaddr_in6 *)addr)->sin6_addr;
		addrsize = sizeof(struct in6_addr);
		break;
	default:
		return ptr;
	}
	port = sockaddr_port(addr);

	buf = rc_vmalloc(sizeof(struct ikev2_traffic_selector)
				+ 2 * addrsize);
	r_ts = (void *)buf->u;
	r_saddr = (uint8_t *)(r_ts + 1);
	r_eaddr = r_saddr + addrsize;

	switch (addr->sa_family) {
	case AF_INET:
		r_ts->ts_type = IKEV2_TS_IPV4_ADDR_RANGE;
		break;
	case AF_INET6:
		r_ts->ts_type = IKEV2_TS_IPV6_ADDR_RANGE;
		break;
	}
	r_ts->protocol_id = proto;
	put_uint16(&r_ts->selector_length,
		   sizeof(struct ikev2_traffic_selector) + 2 * addrsize);
	if (port == 0) {
		put_uint16(&r_ts->start_port, 0);
		put_uint16(&r_ts->end_port, 65535);
	} else {
		put_uint16(&r_ts->start_port, port);
		put_uint16(&r_ts->end_port, port);
	}

	for (i = 0; i < (int)addrsize; ++i) {
		unsigned int bits;
		const int BITS = CHAR_BIT;
		if (prefixlen >= BITS * (i + 1)) {
			bits = 0xFF;
		} else if (prefixlen > BITS * i) {
			bits = 0xFF & (~0U << (BITS * (i + 1) - prefixlen));
		} else {
			bits = 0;
		}
		r_saddr[i] = addrptr[i] & bits;
		r_eaddr[i] = addrptr[i] | ~bits;
	}

	data = (const void *)buf->u;
	resultbuf = rc_vconcat(ptr, data,
				sizeof(struct ikev2_traffic_selector)
				+ 2 * addrsize);
	rc_vfree(buf);

	if (!resultbuf)
		return ptr;
	else {
		struct ikev2payl_ts_h *r_tsh;
		r_tsh = (void *)resultbuf->u;
		r_tsh->num_ts = r_tsh->num_ts + 1;
		return resultbuf;
	}
}

/*
 * Config payload support
 */
void
ikev2_cfg_addr2sockaddr(struct sockaddr *sa, struct rcf_address *a, int *prefixlen)
{
	struct sockaddr_in	*sin;
	struct sockaddr_in6	*sin6;

	switch (a->af) {
	case AF_INET:
		*prefixlen = 32;
		sin = (struct sockaddr_in *)sa;
		memset(sin, 0, sizeof(*sin));
		sin->sin_family = AF_INET;
		SET_SOCKADDR_LEN(sin, sizeof(*sin));
		memcpy(&sin->sin_addr.s_addr, a->address, sizeof(struct in_addr));
		break;
	case AF_INET6:
		*prefixlen = 128;
		sin6 = (struct sockaddr_in6 *)sa;
		memset(sin6, 0, sizeof(*sin6));
		sin6->sin6_family = AF_INET6;
		SET_SOCKADDR_LEN(sin6, sizeof(*sin6));
		memcpy(&sin6->sin6_addr, a->address, sizeof(struct in6_addr));
		break;
	default:
		/* shouldn't happen */
		TRACE((PLOGLOC, "unknown af %d\n", a->af));
		return;
	}
}


/*
 * debug dump Traffic Selectors
 */
static void
ikev2_dump_traffic_selectors(const char *msg,
			     int num_ts,
			     struct ikev2_traffic_selector *ts)
{
	int i;

	plog(PLOG_DEBUG, PLOGLOC, 0, "%s\n", msg);
	for (i = 0;
	     i < num_ts;
	     ++i, ts = (struct ikev2_traffic_selector *)((uint8_t *)ts +
							 get_uint16(&ts->selector_length)))
		ikev2_print_ts(ts);
}

/*
 * debug dump Traffic Selector payload (excluding generic header)
 */
void
ikev2_dump_traffic_selector_h(const char *header, void *payload_data)
{
	struct ikev2payl_ts_h *tsh;

	tsh = (struct ikev2payl_ts_h *)payload_data;
	ikev2_dump_traffic_selectors(header,
				     tsh->num_ts,
				     (struct ikev2_traffic_selector *)(tsh + 1));
}

/*
 * debug dump Traffic Selector payload
 */
void
ikev2_dump_ts(const char *header, struct ikev2payl_traffic_selector *ts_payload)
{
	ikev2_dump_traffic_selectors(header,
				     ts_payload->tsh.num_ts,
				     (struct ikev2_traffic_selector *)(ts_payload + 1));
}

static void
free_selectorlist(struct rcf_selector *s)
{
	struct rcf_selector *s_next;

	for (; s; s = s_next) {
		s_next = s->next;
        s->next = 0;
		rcf_free_selector(s);

		/* NB: rcf_clean_selector() -> rc_free(n) frees the node, so
		 * s is gone here — do NOT touch s->next (ASan caught this
		 * as heap-use-after-free in IKEv2 child-SA selection). */
	}
}

#ifdef ENABLE_NATT

static int ikev2_retreive_ts_addr(struct ikev2_traffic_selector* ts,
                           struct sockaddr **saddr, struct sockaddr **eaddr)
{
    struct sockaddr_storage ss, es;
    int ts_type;
    size_t addrlen;

    if (ts == NULL)
    {
        plog(PLOG_INTERR, PLOGLOC, NULL,
             "Traffic Selector payload must not be null\n");
        return -1;
    }

    memset(&ss, 0, sizeof(struct sockaddr_storage));
    memset(&es, 0, sizeof(struct sockaddr_storage));

    ts_type = ts->ts_type;

    switch(ts_type)
    {
        case IKEV2_TS_IPV4_ADDR_RANGE:
        {
            addrlen = sizeof(struct in_addr);
            uint8_t *addr = (uint8_t*)(ts + 1);
            ((struct sockaddr_in*)&ss)->sin_family = AF_INET;
#ifdef HAVE_SA_LEN
            ((struct sockaddr_in*)&ss)->sin_len = sizeof(struct sockaddr_in);
#endif
            ((struct sockaddr_in*)&es)->sin_family = AF_INET;
#ifdef HAVE_SA_LEN
            ((struct sockaddr_in*)&es)->sin_len = sizeof(struct sockaddr_in);
#endif
            memcpy(&((struct sockaddr_in*)&ss)->sin_addr, addr, sizeof(struct in_addr));
            memcpy(&((struct sockaddr_in*)&es)->sin_addr, addr + addrlen, sizeof(struct in_addr));
            break; 
        }
        case IKEV2_TS_IPV6_ADDR_RANGE:
        {
            addrlen = sizeof(struct in6_addr);
            uint8_t *addr = (uint8_t*)(ts + 1);
            ((struct sockaddr_in6*)&ss)->sin6_family = AF_INET6;
#ifdef HAVE_SA_LEN
            ((struct sockaddr_in6*)&ss)->sin6_len = sizeof(struct sockaddr_in6);
#endif
            ((struct sockaddr_in6*)&es)->sin6_family = AF_INET6;
#ifdef HAVE_SA_LEN
            ((struct sockaddr_in6*)&es)->sin6_len = sizeof(struct sockaddr_in6);
#endif
            memcpy(&((struct sockaddr_in6*)&ss)->sin6_addr, addr, sizeof(struct in6_addr));
            memcpy(&((struct sockaddr_in6*)&es)->sin6_addr, addr + addrlen, sizeof(struct in6_addr));
            break;
        }
        default:
            return -1;
    }

    *saddr = rcs_sadup((struct sockaddr*)&ss);
    *eaddr = rcs_sadup((struct sockaddr*)&es);

    if (*saddr == NULL || *eaddr == NULL)
    {
        if (*saddr != NULL)
            rc_free(*saddr);
        if (*eaddr != NULL)
            rc_free(*eaddr);
        *saddr = NULL;
        *eaddr = NULL;
        return -1;
    }

    return 0;
}


/* sub's address bytes lie within the TS [start, end] range */
static int
ikev2_ts_range_contains(struct ikev2_traffic_selector *ts, struct sockaddr *sub)
{
    size_t al = ikev2_ts_addr_size(ts->ts_type);
    const uint8_t *s = (const uint8_t *)(ts + 1), *e = s + al, *a;

    if (ts->ts_type == IKEV2_TS_IPV4_ADDR_RANGE && sub->sa_family == AF_INET)
        a = (const uint8_t *)&((struct sockaddr_in *)sub)->sin_addr;
    else if (ts->ts_type == IKEV2_TS_IPV6_ADDR_RANGE &&
             sub->sa_family == AF_INET6)
        a = (const uint8_t *)&((struct sockaddr_in6 *)sub)->sin6_addr;
    else
        return 0;
    return memcmp(s, a, al) <= 0 && memcmp(a, e, al) <= 0;
}

/*
 * allow_range: the initiator seat may narrow a returned RANGE locally to
 * sub when the range contains sub (a responder echoing a wildcard SPD
 * range for a transport NAT-T child, L5).  The responder seat keeps
 * rejecting ranges: a transport proposal MUST carry one address
 * (RFC 7296 s2.23.1).
 */
static int
ikev2_ts_substitute_ex(struct ikev2_traffic_selector *ts, struct sockaddr *sub,
                       int allow_range)
{
    struct sockaddr *curr_saddr, *curr_eaddr;
    uint8_t *addr, *saddr;
    size_t addrlen;
    int ts_type;

    if (ts == NULL || sub == NULL)
        return -1;

    /*
     * Only a TS of the IKE SA's own address family can be substituted:
     * the replacement bytes are read from sub with the TS type's address
     * length, so an IPv6 TS over an IPv4 IKE SA would read 16 bytes at
     * sin6_addr of a 16-byte sockaddr_in (heap over-read).  A TS of the
     * other family cannot name this IKE SA's endpoints; leave it alone.
     */
    if ((ts->ts_type == IKEV2_TS_IPV4_ADDR_RANGE && sub->sa_family != AF_INET) ||
        (ts->ts_type == IKEV2_TS_IPV6_ADDR_RANGE && sub->sa_family != AF_INET6))
        return 0;

    if (ikev2_retreive_ts_addr(ts, &curr_saddr, &curr_eaddr) != 0)
    {
        plog(PLOG_INTERR, PLOGLOC, NULL,
             "Could not retreive current addresses from TS payload\n");
        return -1;
    }

    if (rcs_cmpsa_wop(curr_saddr, sub) == 0 &&
        (!allow_range || rcs_cmpsa_wop(curr_eaddr, sub) == 0))
    {
        rc_free(curr_saddr);
        rc_free(curr_eaddr);
        return 0;
    }

    if (rcs_cmpsa_wop(curr_saddr, curr_eaddr) != 0)
    {
        if (allow_range && ikev2_ts_range_contains(ts, sub)) {
            plog(PLOG_INFO, PLOGLOC, NULL,
                 "returned TS is a range %s-%s; narrowing it to %s\n",
                 rcs_sa2str_wop(curr_saddr), rcs_sa2str_wop(curr_eaddr),
                 rcs_sa2str_wop(sub));
        } else {
            plog(PLOG_INTWARN, PLOGLOC, NULL,
                 "IP addresses are range, skipping address substitution\n");
            rc_free(curr_saddr);
            rc_free(curr_eaddr);
            return -1;
        }
    }

    ts_type = ts->ts_type;

    switch(ts_type)
    {
        case IKEV2_TS_IPV4_ADDR_RANGE:
            {
                addrlen = sizeof(struct in_addr);
                addr = (uint8_t*)&((struct sockaddr_in*)sub)->sin_addr;
                break;
            }
        case IKEV2_TS_IPV6_ADDR_RANGE:
            {
                addrlen = sizeof(struct in6_addr);
                addr = (uint8_t*)&((struct sockaddr_in6*)sub)->sin6_addr;
                break;
            }
        default:
            rc_free(curr_saddr);
            rc_free(curr_eaddr);
            return -1;
    }

    saddr = (uint8_t*)(ts + 1);
    memcpy(saddr, addr, addrlen);
    memcpy(saddr + addrlen, addr, addrlen);

    rc_free(curr_saddr);
    rc_free(curr_eaddr);
    return 0;
}

/*
 * Substitute every Traffic Selector of one TS payload (RFC 7296 2.23.1:
 * all TSi/TSr entries of a NAT transport-mode SA name the IKE endpoints,
 * and there MAY be several).  The walk is bounded by the payload length
 * itself, so it is safe even if ikev2_check_ts_payload() did not run; a
 * payload with no TS at all is malformed for this purpose.
 */
static int
ikev2_ts_payload_substitute(struct ikev2_payload_header *pl,
                            struct sockaddr *sub, int allow_range)
{
    struct ikev2payl_traffic_selector *payl;
    uint8_t *p, *end;
    unsigned int i, num_ts, ts_len, addrsize;
    size_t pl_len;

    payl = (struct ikev2payl_traffic_selector *)pl;
    pl_len = get_payload_length(pl);
    if (pl_len < sizeof(*payl))
        return -1;
    num_ts = payl->tsh.num_ts;
    if (num_ts == 0) {
        plog(PLOG_PROTOERR, PLOGLOC, NULL,
             "TS payload carries no Traffic Selector\n");
        return -1;
    }

    p = (uint8_t *)(payl + 1);
    end = (uint8_t *)pl + pl_len;
    for (i = 0; i < num_ts; ++i) {
        struct ikev2_traffic_selector *ts;

        if ((size_t)(end - p) < sizeof(struct ikev2_traffic_selector))
            return -1;
        ts = (struct ikev2_traffic_selector *)p;
        addrsize = ikev2_ts_addr_size(ts->ts_type);
        ts_len = get_uint16(&ts->selector_length);
        if (addrsize == 0 ||
            ts_len < sizeof(struct ikev2_traffic_selector) + 2 * addrsize ||
            (size_t)(end - p) < ts_len)
            return -1;
        if (ikev2_ts_substitute_ex(ts, sub, allow_range) != 0)
            return -1;
        p += ts_len;
    }
    return 0;
}

/*
 * The single IP address of a transport-mode TS payload's first selector
 * (RFC 7296 s2.23.1: transport TS entries carry exactly one address), or
 * NULL when that selector is a range.  A range has no "original address"
 * to give the kernel for the checksum fixup; returning its start (often
 * 0.0.0.0) would program a bogus delta.  Caller owns the copy.
 */
static struct sockaddr *
ikev2_ts_payload_original_addr(struct ikev2_payload_header *pl)
{
	struct ikev2payl_traffic_selector *payl;
	struct ikev2_traffic_selector *ts;
	struct sockaddr *saddr = NULL, *eaddr = NULL;

	if (pl == NULL)
		return NULL;
	payl = (struct ikev2payl_traffic_selector *)pl;
	if (get_payload_length(pl) < sizeof(*payl) + sizeof(*ts) ||
	    payl->tsh.num_ts == 0)
		return NULL;
	ts = (struct ikev2_traffic_selector *)(payl + 1);
	if (ikev2_retreive_ts_addr(ts, &saddr, &eaddr) != 0)
		return NULL;
	if (rcs_cmpsa_wop(saddr, eaddr) != 0) {
		rc_free(saddr);
		saddr = NULL;
	}
	rc_free(eaddr);
	return saddr;
}

/*
 * Intersect one proposed TS with one selector-derived TS of the same type.
 * Writes the result into out (sizeof(*ts) + 2*addrsize bytes) and returns
 * 1, or 0 when they do not overlap.  Addresses, ports and protocol are all
 * intersected, so the result is a subset of BOTH inputs (RFC 7296 s2.9).
 */
static int
ikev2_ts_intersect(const struct ikev2_traffic_selector *p,
		   const struct ikev2_traffic_selector *q, size_t addrsize,
		   struct ikev2_traffic_selector *out)
{
	const uint8_t *ps = (const uint8_t *)(p + 1), *pe = ps + addrsize;
	const uint8_t *qs = (const uint8_t *)(q + 1), *qe = qs + addrsize;
	uint8_t *os = (uint8_t *)(out + 1), *oe = os + addrsize;
	unsigned int psp, pep, qsp, qep, sp, ep;
	uint8_t proto;

	if (p->ts_type != q->ts_type)
		return 0;
	if (p->protocol_id == IKEV2_TS_PROTO_ANY)
		proto = q->protocol_id;
	else if (q->protocol_id == IKEV2_TS_PROTO_ANY ||
		 q->protocol_id == p->protocol_id)
		proto = p->protocol_id;
	else
		return 0;
	psp = get_uint16(&p->start_port); pep = get_uint16(&p->end_port);
	qsp = get_uint16(&q->start_port); qep = get_uint16(&q->end_port);
	sp = psp > qsp ? psp : qsp;
	ep = pep < qep ? pep : qep;
	if (sp > ep)
		return 0;
	memcpy(os, memcmp(ps, qs, addrsize) >= 0 ? ps : qs, addrsize);
	memcpy(oe, memcmp(pe, qe, addrsize) <= 0 ? pe : qe, addrsize);
	if (memcmp(os, oe, addrsize) > 0)
		return 0;
	out->ts_type = p->ts_type;
	out->protocol_id = proto;
	put_uint16(&out->selector_length, sizeof(*out) + 2 * addrsize);
	put_uint16(&out->start_port, sp);
	put_uint16(&out->end_port, ep);
	return 1;
}

rc_vchar_t *
ikev2_ts_narrow_to_proposal(struct ikev2_payload_header *proposed,
			    const rc_vchar_t *selresp, int *nomem)
{
	struct ikev2payl_traffic_selector *payl;
	const struct ikev2payl_ts_h *qh;
	const uint8_t *pp, *pend, *qp, *qend;
	rc_vchar_t *out;
	struct ikev2payl_ts_h *oh;
	size_t pl_len, olen, cap;
	unsigned int i, j, n = 0;

	*nomem = 0;
	if (proposed == NULL || selresp == NULL ||
	    selresp->l < sizeof(struct ikev2payl_ts_h))
		return NULL;
	pl_len = get_payload_length(proposed);
	if (pl_len < sizeof(*payl))
		return NULL;
	payl = (struct ikev2payl_traffic_selector *)proposed;
	qh = (const struct ikev2payl_ts_h *)selresp->v;

	/* worst case: every pair intersects; IPv6 entries are the largest */
	cap = (size_t)payl->tsh.num_ts * qh->num_ts;
	if (cap > 255)
		cap = 255;
	olen = sizeof(*oh) + cap * (sizeof(struct ikev2_traffic_selector) +
				    2 * sizeof(struct in6_addr));
	out = rc_vmalloc(olen);
	if (out == NULL) {
		*nomem = 1;
		return NULL;
	}
	memset(out->v, 0, out->l);
	oh = (struct ikev2payl_ts_h *)out->v;
	olen = sizeof(*oh);

	pp = (const uint8_t *)(payl + 1);
	pend = (const uint8_t *)proposed + pl_len;
	for (i = 0; i < payl->tsh.num_ts && n < cap; ++i) {
		const struct ikev2_traffic_selector *p =
		    (const struct ikev2_traffic_selector *)pp;
		size_t paddr, plen;

		if ((size_t)(pend - pp) < sizeof(*p))
			break;
		paddr = ikev2_ts_addr_size(p->ts_type);
		plen = get_uint16(&p->selector_length);
		if (paddr == 0 || plen < sizeof(*p) + 2 * paddr ||
		    (size_t)(pend - pp) < plen)
			break;

		qp = (const uint8_t *)(qh + 1);
		qend = (const uint8_t *)selresp->v + selresp->l;
		for (j = 0; j < qh->num_ts && n < cap; ++j) {
			const struct ikev2_traffic_selector *q =
			    (const struct ikev2_traffic_selector *)qp;
			size_t qlen;

			if ((size_t)(qend - qp) < sizeof(*q))
				break;
			qlen = get_uint16(&q->selector_length);
			if (qlen < sizeof(*q) || (size_t)(qend - qp) < qlen)
				break;
			if (q->ts_type == p->ts_type &&
			    qlen >= sizeof(*q) + 2 * paddr &&
			    ikev2_ts_intersect(p, q, paddr,
				(struct ikev2_traffic_selector *)
				((uint8_t *)out->v + olen))) {
				olen += sizeof(*q) + 2 * paddr;
				++n;
			}
			qp += qlen;
		}
		pp += plen;
	}
	if (n == 0) {
		rc_vfree(out);
		return NULL;
	}
	oh->num_ts = (uint8_t)n;
	/* shrink to the exact length (a failed shrink keeps the larger
	 * buffer, which is still valid for olen bytes) */
	if (rc_vrealloc(out, olen) == NULL)
		out->l = olen;
	return out;
}

int ikev2_addr_substitute(struct ikev2_child_sa *child_sa, 
                          struct ikev2_payload_header *ts_i_pl,
                          struct ikev2_payload_header *ts_r_pl)
{
    struct sockaddr *sub_i, *sub_r;
    struct ikev2_sa* ike_sa;
    int err = -1;
    int init_nated, resp_nated;
    int xi;

    if (child_sa == NULL || ts_i_pl == NULL || ts_r_pl == NULL)
        return err;

    ike_sa = child_sa->parent;
    if (ike_sa == NULL)
        return err;

    if (ike_sa->behind_nat == 0 && ike_sa->peer_behind_nat == 0)
        return 0;
    
    /*
     * TSi/TSr name the initiator/responder of THIS exchange, which for a
     * CREATE_CHILD_SA is not necessarily the IKE SA initiator: the
     * original responder may start a rekey (e.g. after its inbound SA
     * vanished).  Every role below is therefore the child exchange role
     * (child_sa->is_initiator), not the IKE SA role.  Keying it on the
     * IKE SA made a NATed IKE initiator, answering its peer's
     * CREATE_CHILD_SA, rewrite the PEER's TSi with its own address and
     * refuse the rekey with TS_UNACCEPTABLE.
     */
    xi = child_sa->is_initiator ? 1 : 0;

    if (xi)
    {                                                                                                                                                              
        if (child_sa->selector == NULL || ike_ipsec_mode(child_sa->selector->pl) != RCT_IPSM_TRANSPORT)                                                                                                                    
            return 0;                                                                                                                                                                        
    }else 
    {                                                                                                                                                                                 
        if (!child_sa->child_param.use_transport_mode)                                                                                                                                       
            return 0;                                                                                                                                                                        
    }

    /*
     * RFC 7296 §2.23.1: substitute only the TS of a NATed party.
     * TSi names the initiator, TSr the responder.  From this seat's
     * behind_nat / peer_behind_nat flags:
     *   initiator NATed → rewrite TSi; responder NATed → rewrite TSr.
     */
    init_nated = xi ? ike_sa->behind_nat
                                      : ike_sa->peer_behind_nat;
    resp_nated = xi ? ike_sa->peer_behind_nat
                                      : ike_sa->behind_nat;
    sub_i = xi ? ike_sa->local : ike_sa->remote;
    sub_r = xi ? ike_sa->remote : ike_sa->local; 

    /*
     * N4 (RFC 3948 s3.1.2 / RFC 7296 s2.23.1): stash the ORIGINAL
     * addresses carried in the received TS payloads into oa_i/oa_r BEFORE
     * rewriting, on BOTH seats.  The kernel's incremental TCP/UDP checksum
     * fixup needs the addresses the SENDER used in its pseudo-header,
     * i.e. the addresses as the peer sees them:
     *   responder: the initiator's proposed TSi/TSr (IP1, IPN2);
     *   initiator: the TSi/TSr the responder returned, which per s2.23.1
     *              it narrowed from its substituted TS (IPN1, IP2) - the
     *              RFC's "store the original returned Traffic Selectors".
     * Never our own SA endpoint: an OA equal to the SA address is ignored
     * by FreeBSD key_setnatt() ("Ignore address if it the same"), leaving
     * no OA at all, and udp_ipsec_adjust_cksum() then marks TCP
     * CSUM_DATA_VALID so its checksum is never checked.  A range TS has
     * no single original; leave that OA unset rather than guessing.
     */
    err = 0;
    if (init_nated) {
        if (ike_sa->oa_i == NULL)
            ike_sa->oa_i = ikev2_ts_payload_original_addr(ts_i_pl);
        err = ikev2_ts_payload_substitute(ts_i_pl, sub_i, xi);
        if (err == 0)
            plog(PLOG_INFO, PLOGLOC, NULL,
                 "NAT-T transport: substituted TSi with %s\n",
                 rcs_sa2str_wop(sub_i));
    }
    if (err == 0 && resp_nated) {
        if (ike_sa->oa_r == NULL)
            ike_sa->oa_r = ikev2_ts_payload_original_addr(ts_r_pl);
        err = ikev2_ts_payload_substitute(ts_r_pl, sub_r, xi);
        if (err == 0)
            plog(PLOG_INFO, PLOGLOC, NULL,
                 "NAT-T transport: substituted TSr with %s\n",
                 rcs_sa2str_wop(sub_r));
    }

    return err;
}

#endif

struct rcf_selector *
ike_conf_find_ikev2sel_by_ts(struct ikev2_payload_header *ts_remoteside,
			     struct ikev2_payload_header *ts_localside,
			     struct ikev2_child_sa *child_sa, sa_family_t af,
			     struct rcf_remote *rmconf)
{
	/* int      contained = 0;  */
	struct ikev2_child_param *param = &child_sa->child_param;
	struct ikev2payl_traffic_selector *ts_r;
	struct ikev2payl_traffic_selector *ts_l;
	int src_prefixlen;
	int dst_prefixlen;
	unsigned int upper_layer_protocol;
	struct rcf_selector *s;
	struct rcf_selector *s_next;
	int err;
	struct rc_addrlist *srclist;
	struct rc_addrlist *dstlist;
	rc_type action;

	ts_r = (struct ikev2payl_traffic_selector *)ts_remoteside;
	ts_l = (struct ikev2payl_traffic_selector *)ts_localside;

	IF_TRACE( {
		 trace_debug(PLOGLOC, "ike_conf_find_ikev2sel_by_ts\n");
		 ikev2_dump_ts("remote", ts_r);
		 ikev2_dump_ts("local", ts_l);
	});

	if (rcf_get_selectorlist(&s)) {
		TRACE((PLOGLOC, "rcf_get_selectorlist() failed\n"));
		return 0;
	}
	for (; s; s_next = s->next, rcf_free_selector(s), s = s_next) {
		assert(s->pl != NULL);
		action = s->pl->action;
		if (!action)
			POLICY_DEFAULT(action, action, 0);
		if (action != RCT_ACT_AUTO_IPSEC)
			continue;

		/* use only if the selector is for the remote node */
		if (! ((s->pl->rm_index == NULL && rmconf->rm_index == NULL) ||
		       (s->pl->rm_index != NULL && rmconf->rm_index != NULL &&
			rc_vmemcmp(s->pl->rm_index, rmconf->rm_index) == 0))) {
			continue;
		}

		if (s->direction != RCT_DIR_OUTBOUND)
			continue;

#ifdef notyet
		/*
		 * if (no corresponding outbound config)
		 *     continue;
		 */
		for (o = rcf_selector_head; o; o = o->next) {
			if (o->direction == RCT_DIR_INBOUND
			    && addrlist_equal(s->src, o->dst)
			    && addrlist_equal(s->dst, o->src))
				break;
		}
		if (!o) {
			TRACE((PLOGLOC,
			       "no corresponding outbound selector\n"));
			continue;
		}
#endif

		if (ike_ipsec_mode(s->pl) == RCT_IPSM_TRANSPORT) {
			if (!param->use_transport_mode)
				continue;
		}

		srclist = dstlist = 0;
		err = rcs_extend_addrlist(s->src, &srclist);
		if (err != 0) {
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTWARN, PLOGLOC,
				   "expanding src address of selector %s: %s\n",
				   rc_vmem2str(s->sl_index), gai_strerror(err));
			goto next_selector;
		}
		if (!srclist) {
			TRACE((PLOGLOC, "empty srclist\n"));
			goto next_selector;
		}

		/* address family  check*/
		if (srclist->a.ipaddr->sa_family != af) {
			rcs_free_addrlist(srclist);
			continue;
		}

		err = rcs_extend_addrlist(s->dst, &dstlist);
		if (err != 0) {
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTWARN, PLOGLOC,
				   "expanding dst address of selector %s: %s\n",
				   rc_vmem2str(s->sl_index), gai_strerror(err));
			goto next_selector;
		}
		if (!dstlist) {
			if (LIST_EMPTY(&child_sa->lease_list)) {
				TRACE((PLOGLOC, "empty dstlist\n"));
				goto next_selector;
			}
		}
		/*
		   else if (! LIST_EMPTY(&child_sa->lease_list)
		   && ) {
		   TRACE((PLOGLOC, "skipping non-empty dst selector\n"));
		   goto next_selector;
		   }
		*/
		assert(dstlist ||
		       (!dstlist && !LIST_EMPTY(&child_sa->lease_list)));

#if 0				/* it looks like spmd uses only the first address of expanded addresses */
		upper_layer_protocol = s->upper_layer_protocol;
		if (upper_layer_protocol == RC_PROTO_ANY)
			upper_layer_protocol = IKEV2_TS_PROTO_ANY;

		for (src = srclist; src; src = src->next) {
			if (ts_payload_is_matching(ts_r,
						   upper_layer_protocol,
						   src->a.ipaddr,
						   src->prefixlen)) {
				for (dst = dstlist; dst; dst = dst->next) {
					if (ts_payload_is_matching(ts_i,
								   upper_layer_protocol,
								   dst->a.ipaddr,
								   dst->prefixlen)) {
						goto found;
					}
				}
			}
		}

		continue;

	      found:
		...;
#else
		if (srclist && srclist->next) {
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "selector %s src is ambiguous, using the first one of the expanded addresses\n",
			     rc_vmem2str(s->sl_index));
		}
		if (dstlist->next) {
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "selector %s dst is ambiguous, using the first one of the expanded addresses\n",
			     rc_vmem2str(s->sl_index));
		}
#endif

		/*
		 * see whether the TS is acceptable for this selector
		 */
		src_prefixlen = srclist ? addr_prefixlen(srclist) : 0;
		dst_prefixlen = dstlist ? addr_prefixlen(dstlist) : 0;
		upper_layer_protocol = s->upper_layer_protocol;
		if (upper_layer_protocol == RC_PROTO_ANY)
			upper_layer_protocol = IKEV2_TS_PROTO_ANY;
		if (ts_payload_is_matching(ts_l,
					   upper_layer_protocol,
					   srclist->a.ipaddr,
					   src_prefixlen) &&
		    LIST_EMPTY(&child_sa->lease_list) &&
		    dstlist &&
		    ts_payload_is_matching(ts_r,
					   upper_layer_protocol,
					   dstlist->a.ipaddr,
					   dst_prefixlen)) {
			TRACE((PLOGLOC, "using selector %s\n",
			       rc_vmem2str(s->sl_index)));
			param->ts_r = ts_add_return(param->ts_r,
					       upper_layer_protocol,
					       srclist->a.ipaddr,
					       src_prefixlen);
			param->ts_i = ts_add_return(param->ts_i,
					       upper_layer_protocol,
					       dstlist->a.ipaddr,
					       dst_prefixlen);
			IF_TRACE({
				TRACE((PLOGLOC, "traffic selectors for response:\n"));
				ikev2_dump_traffic_selector_h("TSi",
							      param->ts_i->v);
				ikev2_dump_traffic_selector_h("TSr",
							      param->ts_r->v);
			});
			if (!child_sa->srclist)
				child_sa->srclist = srclist;
			if (!child_sa->dstlist)
				child_sa->dstlist = dstlist;
			free_selectorlist(s->next);
			s->next = 0;
			return s;
		} else if (ts_payload_is_matching(ts_l,
						  upper_layer_protocol,
						  srclist->a.ipaddr,
						  src_prefixlen) &&
			   ! LIST_EMPTY(&child_sa->lease_list)) {
			/*
TSi: 0.0.0.0/0, TSr: 0.0.0.0/0
selector: IP_ANY - 192.0.2.0/24, addrpool 192.0.2.200-192.0.2.250

			*/
			/*
			 * if peer requested INTERNAL_IP*_ADDR,
			 * confirm TS matches with allocated address,
			 * then check if peer requests dual stack
			 */
			struct rcf_address	*a;
			struct rcf_address	*target;
			struct sockaddr_storage	ss;
			int prefixlen;

			target = 0;
			for (a = LIST_FIRST(&child_sa->lease_list);
			     a != 0;
			     a = LIST_NEXT(a, link_sa)) {
				if (a->af != af) /* Match the address family */
					continue;
				ikev2_cfg_addr2sockaddr((struct sockaddr *)&ss,
							a,
							&prefixlen);
				if (ts_payload_is_matching(ts_r,
							   upper_layer_protocol,
							   (struct sockaddr *)&ss,
							   prefixlen)) {
					target = a;
					break;
				}
			}
			if (!target)
				goto next_selector;

			TRACE((PLOGLOC, "using selector %s\n",
			       rc_vmem2str(s->sl_index)));

			param->ts_r = ts_add_return(param->ts_r,
					       upper_layer_protocol,
					       srclist->a.ipaddr,
					       src_prefixlen);
			ikev2_cfg_addr2sockaddr((struct sockaddr *)&ss,
						target,
						&prefixlen);
			param->ts_i = ts_add_return(param->ts_i,
					       upper_layer_protocol,
					       (struct sockaddr *)&ss,
					       prefixlen);

			IF_TRACE({
				TRACE((PLOGLOC, "traffic selectors for response:\n"));
				ikev2_dump_traffic_selector_h("TSi",
							      param->ts_i->v);
				ikev2_dump_traffic_selector_h("TSr",
							      param->ts_r->v);
			});
			if (!child_sa->srclist)
				child_sa->srclist = srclist;
			if (!child_sa->dstlist)
				child_sa->dstlist = dstlist;
			free_selectorlist(s->next);
			s->next = 0;
			return s;
		}

	      next_selector:
		if (srclist)
			rcs_free_addrlist(srclist);
		if (dstlist)
			rcs_free_addrlist(dstlist);
	}
	return 0;

#ifdef notyet
	/*
	 * It is possible for the Responder's policy to contain multiple smaller
	 * ranges, all encompassed by the Initiator's traffic selector, and with
	 * the Responder's policy being that each of those ranges should be sent
	 * over a different SA. Continuing the example above, Bob might have a
	 * policy of being willing to tunnel those addresses to and from Alice,
	 * but might require that each address pair be on a separately
	 * negotiated CHILD_SA. If Alice generated her request in response to an
	 * incoming packet from 10.2.16.43 to 10.16.2.123, there would be no way
	 * for Bob to determine which pair of addresses should be included in
	 * this tunnel, and he would have to make his best guess or reject the
	 * request with a status of SINGLE_PAIR_REQUIRED.
	 *
	 * If Bob's policy does not allow him to accept the entire set of
	 * traffic selectors in Alice's request, but does allow him to accept
	 * the first selector of TSi and TSr, then Bob MUST narrow the traffic
	 * selectors to a subset that includes Alice's first choices.
	 */
	if (contsel && contsel->policy->ipsec->require_unique) {

		tsi = first of TSi;
		tsr = first of TSr;
		if (tsi->startaddr == tsi->endaddr
		    && tsr->startaddr == tsr->endaddr) {
			/* narrow to the first ts; */
			param->ts_i = rc_vnew(...);
			param->ts_r = rc_vnew(...);
		} else {
			param->single_pair_retuired = TRUE;
			return 0;
		}
	}

	if (contsel) {
		if (contained >= 2)
			param->additional_ts_possible = TRUE;
		return contsel;
	}
	return 0;
#endif
}

/*
 * compare two address lists
 * returns TRUE if identical, FALSE otherwise
 */
int addrlist_equal(struct rc_addrlist *, struct rc_addrlist *)
	GCC_ATTRIBUTE((unused));

int
addrlist_equal(struct rc_addrlist *a0, struct rc_addrlist *b0)
{
	struct rc_addrlist *a, *b;

	for (a = a0, b = b0; a && b; a = a->next, b = b->next) {
		if (a->type != b->type)
			return FALSE;
		if (a->port != b->port)
			return FALSE;
		if (a->prefixlen != b->prefixlen)
			return FALSE;
		switch (a->type) {
		case RCT_ADDR_INET:
			if (!sockaddr_compare_with_prefix(a->a.ipaddr, b->a.ipaddr, a->prefixlen))
				return FALSE;
			break;
		case RCT_ADDR_FQDN:
		case RCT_ADDR_MACRO:
		case RCT_ADDR_FILE:
			if (rc_vmemcmp(a->a.vstr, b->a.vstr) != 0)
				return FALSE;
			break;
		default:
			TRACE((PLOGLOC, "unexpected: %d %d\n", a->type, b->type));
			return FALSE;
		}
	}

	if (a != 0 || b != 0)
		return FALSE;

	return TRUE;
}

/*
 * returns TRUE if one of the addrlist in l contains addr
 */
static int
addrlist_match(struct rc_addrlist *l, struct sockaddr *addr)
{
	int prefixlen;

	for (; l; l = l->next) {
		switch (l->type) {
		case RCT_ADDR_INET:
			prefixlen = addr_prefixlen(l);
			if (sockaddr_compare_with_prefix(addr, l->a.ipaddr, prefixlen))
				return TRUE;
			break;
		case RCT_ADDR_MACRO:
			/* IP_ANY wildcard matches any concrete address */
			return TRUE;
		default:
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "unsupported address type (%s) in selector addreses list\n",
				   rct2str(l->type));
			return FALSE;
			break;
		}
	}
	return FALSE;
}

struct rcf_selector *
ike_conf_find_selector_by_addr(struct sockaddr *local, struct sockaddr *remote)
{
	struct rcf_selector *s;
	struct rc_addrlist *s_local;
	struct rc_addrlist *s_remote;

	for (s = rcf_selector_head; s; s = s->next) {
		if (s->direction != RCT_DIR_OUTBOUND)
			continue;

		s_local = s->src;
		s_remote = s->dst;
		if ((!local || addrlist_match(s_local, local))
		    && addrlist_match(s_remote, remote)) {
			return s;
		}
	}
	return 0;
}

/* XXX these tables should be generated dynamically from crypto lib
 * information (for IKE SA) or kernel information (for IPsec SA) */

/*
 * CONF_VARAIBLE_KEYLEN:	config racoon_code does not imply key length
 * PROTO_VARAIBLE_KEYLEN:	protocol needs key length attribute
 */
#define	CONF_VARIABLE_KEYLEN	0x8000
#define	PROTO_VARIABLE_KEYLEN	0x4000
#define	IS_CONF_VARIABLE_KEYLEN(_alg)	(((_alg).flags & CONF_VARIABLE_KEYLEN) != 0)
#define	IS_PROTO_VARIABLE_KEYLEN(_alg)	(((_alg).flags & PROTO_VARIABLE_KEYLEN) != 0)

#define	KEYLEN(_alg)		((_alg).keylen)

#define	ALG_ENC(rc, id, klen, noncelen, flags, def)	{ (rc), (id), (klen), (noncelen), (flags), 0, (def) }

static struct algdef ikev2_transf_encr[] = {
	/* Deprecated ciphers (RFC 8247 s2.1 / RFC 8221 s5 MUST NOT, RFC 9395
	 * s5 DEPRECATED; DES-family also NSA): allow_*_deprecated gated by
	 * ike_conf_check / ikev2_proplist_filter_deprecated, implemented over
	 * the OpenSSL 3 legacy provider and probed at runtime (.available).
	 * RFC 7296 s3.3.5: DES and IDEA are fixed-length (no KEY_LENGTH);
	 * RC5, CAST and Blowfish are variable with a 128-bit default when the
	 * attribute is absent -- iked offers 128 with the attribute and
	 * accepts a peer's attribute-less offer as 128
	 * (ikev2_compare_attributes). */
	ALG_ENC(RCT_ALG_DES_CBC_IV64,	IKEV2TRANSF_ENCR_DES_IV64, 8, 0, 0, &encr_des_iv64),
	ALG_ENC(RCT_ALG_DES_CBC,	IKEV2TRANSF_ENCR_DES,	8,  0, 0, &encr_des),
	ALG_ENC(RCT_ALG_DES3_CBC,	IKEV2TRANSF_ENCR_3DES,  24, 0, 0, &encr_triple_des),
	ALG_ENC(RCT_ALG_RC5_CBC,	IKEV2TRANSF_ENCR_RC5,	16, 0, PROTO_VARIABLE_KEYLEN, &encr_rc5_128),
	ALG_ENC(RCT_ALG_IDEA_CBC,	IKEV2TRANSF_ENCR_IDEA,	16, 0, 0, &encr_idea),
	ALG_ENC(RCT_ALG_CAST128_CBC,	IKEV2TRANSF_ENCR_CAST,	16, 0, PROTO_VARIABLE_KEYLEN, &encr_cast128),
	ALG_ENC(RCT_ALG_BLOWFISH_CBC,	IKEV2TRANSF_ENCR_BLOWFISH, 16, 0, PROTO_VARIABLE_KEYLEN, &encr_blowfish128),
	/* ENCR_3IDEA: IANA lists no specification (RFC 2451 does not define
	 * a triple-IDEA construction), so there is nothing to implement; the
	 * row exists only so config check can say so (no definition). */
	ALG_ENC(RCT_ALG_IDEA3_CBC,	IKEV2TRANSF_ENCR_3IDEA,	0,  0, 0, 0),
	ALG_ENC(RCT_ALG_DES_CBC_IV32,	IKEV2TRANSF_ENCR_DES_IV32, 8, 0, 0, &encr_des_iv32),
	ALG_ENC(RCT_ALG_NULL_ENC,	IKEV2TRANSF_ENCR_NULL,	0,  0, 0, &encr_null),
	ALG_ENC(RCT_ALG_RIJNDAEL_CBC,	IKEV2TRANSF_ENCR_AES_CBC, 16, 0, CONF_VARIABLE_KEYLEN | PROTO_VARIABLE_KEYLEN, &encr_aes128),
	ALG_ENC(RCT_ALG_RIJNDAEL_CBC,	IKEV2TRANSF_ENCR_AES_CBC, 24, 0, CONF_VARIABLE_KEYLEN | PROTO_VARIABLE_KEYLEN, &encr_aes192),
	ALG_ENC(RCT_ALG_RIJNDAEL_CBC,	IKEV2TRANSF_ENCR_AES_CBC, 32, 0, CONF_VARIABLE_KEYLEN | PROTO_VARIABLE_KEYLEN, &encr_aes256),
	ALG_ENC(RCT_ALG_AES128_CBC,	IKEV2TRANSF_ENCR_AES_CBC, 16, 0, PROTO_VARIABLE_KEYLEN, &encr_aes128),
	ALG_ENC(RCT_ALG_AES192_CBC,	IKEV2TRANSF_ENCR_AES_CBC, 24, 0, PROTO_VARIABLE_KEYLEN, &encr_aes192),
	ALG_ENC(RCT_ALG_AES256_CBC,	IKEV2TRANSF_ENCR_AES_CBC, 32, 0, PROTO_VARIABLE_KEYLEN, &encr_aes256),
	ALG_ENC(RCT_ALG_AES_CTR,	IKEV2TRANSF_ENCR_AES_CTR, 16, 4, CONF_VARIABLE_KEYLEN | PROTO_VARIABLE_KEYLEN, &encr_aesctr128),
	ALG_ENC(RCT_ALG_AES_CTR,	IKEV2TRANSF_ENCR_AES_CTR, 24, 4, CONF_VARIABLE_KEYLEN | PROTO_VARIABLE_KEYLEN, &encr_aesctr192),
	ALG_ENC(RCT_ALG_AES_CTR,	IKEV2TRANSF_ENCR_AES_CTR, 32, 4, CONF_VARIABLE_KEYLEN | PROTO_VARIABLE_KEYLEN, &encr_aesctr256),
	/* AES-GCM ICV16: ESP RFC 4106 and IKE RFC 5282. */
	ALG_ENC(RCT_ALG_AES_GCM,	IKEV2TRANSF_ENCR_AES_GCM_ICV16, 16, 4, PROTO_VARIABLE_KEYLEN, &encr_aesgcm128),
	ALG_ENC(RCT_ALG_AES_GCM,	IKEV2TRANSF_ENCR_AES_GCM_ICV16, 24, 4, PROTO_VARIABLE_KEYLEN, &encr_aesgcm192),
	ALG_ENC(RCT_ALG_AES_GCM,	IKEV2TRANSF_ENCR_AES_GCM_ICV16, 32, 4, PROTO_VARIABLE_KEYLEN, &encr_aesgcm256),
	/* AES-GCM ICV12/8: ESP RFC 4106 only — IKE GCM is ICV16 (RFC 5282). */
	ALG_ENC(RCT_ALG_AES_GCM12,	IKEV2TRANSF_ENCR_AES_GCM_ICV12, 16, 4, PROTO_VARIABLE_KEYLEN, 0),
	ALG_ENC(RCT_ALG_AES_GCM12,	IKEV2TRANSF_ENCR_AES_GCM_ICV12, 24, 4, PROTO_VARIABLE_KEYLEN, 0),
	ALG_ENC(RCT_ALG_AES_GCM12,	IKEV2TRANSF_ENCR_AES_GCM_ICV12, 32, 4, PROTO_VARIABLE_KEYLEN, 0),
	ALG_ENC(RCT_ALG_AES_GCM8,	IKEV2TRANSF_ENCR_AES_GCM_ICV8, 16, 4, PROTO_VARIABLE_KEYLEN, 0),
	ALG_ENC(RCT_ALG_AES_GCM8,	IKEV2TRANSF_ENCR_AES_GCM_ICV8, 24, 4, PROTO_VARIABLE_KEYLEN, 0),
	ALG_ENC(RCT_ALG_AES_GCM8,	IKEV2TRANSF_ENCR_AES_GCM_ICV8, 32, 4, PROTO_VARIABLE_KEYLEN, 0),
	/* AES-CCM all three RFC 4309 tag lengths.  Probe 2026-10-07 on box
	 * OpenSSL 3.5.8: AES-128/192/256 x M=8/12/16 ALL round-trip P/P with
	 * the RFC 3610 ctrl order (SET_L/IVLEN/TAG before the second init;
	 * decrypt received-tag before the ciphertext update).  The earlier
	 * "M=8/16 F" was a probe-side ctrl-order bug, not a library gap.
	 * aes_ccm=ICV-12 (transform 15), aes_ccm8=14, aes_ccm16=16.
	 * nonce_len 3 is the RFC 4309 salt; key = AES key || 3-octet salt. */
	ALG_ENC(RCT_ALG_AES_CCM8,	IKEV2TRANSF_ENCR_AES_CCM_8, 16, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm8),
	ALG_ENC(RCT_ALG_AES_CCM8,	IKEV2TRANSF_ENCR_AES_CCM_8, 24, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm8_192),
	ALG_ENC(RCT_ALG_AES_CCM8,	IKEV2TRANSF_ENCR_AES_CCM_8, 32, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm8_256),
	ALG_ENC(RCT_ALG_AES_CCM,	IKEV2TRANSF_ENCR_AES_CCM_12, 16, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm12),
	ALG_ENC(RCT_ALG_AES_CCM,	IKEV2TRANSF_ENCR_AES_CCM_12, 24, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm12_192),
	ALG_ENC(RCT_ALG_AES_CCM,	IKEV2TRANSF_ENCR_AES_CCM_12, 32, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm12_256),
	ALG_ENC(RCT_ALG_AES_CCM16,	IKEV2TRANSF_ENCR_AES_CCM_16, 16, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm16),
	ALG_ENC(RCT_ALG_AES_CCM16,	IKEV2TRANSF_ENCR_AES_CCM_16, 24, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm16_192),
	ALG_ENC(RCT_ALG_AES_CCM16,	IKEV2TRANSF_ENCR_AES_CCM_16, 32, 3, PROTO_VARIABLE_KEYLEN, &encr_aesccm16_256),
	/* ChaCha20-Poly1305 (RFC 7634).  RFC 8439 §2.8.2 tag matched on
	 * OpenSSL 3.5.8.  ESP is positive on BOTH legs: Linux XFRM via the
	 * rfc7539esp(chacha20,poly1305) template (lib/if_xfrm.c), FreeBSD
	 * via SADB_X_EALG_CHACHA20POLY1305 (lib/rc_type.c).  IKE transform
	 * id 28 / config token chacha20_poly1305. */
	ALG_ENC(RCT_ALG_CHACHA20_POLY1305, IKEV2TRANSF_ENCR_CHACHA20_POLY1305, 32, 4, 0, &encr_chacha20poly1305),
	/* NULL_AUTH_AES_GMAC (RFC 4543, transform 21): AES-GMAC ESP AEAD.
	 * IKE-data-plane only — no IKE SA encryptor, so generator stays 0
	 * (mirrors the ESP-only AES-GCM ICV8/12 rows).  nonce_len 4 is the
	 * RFC 4543 salt (same as GCM); key = AES key || 4-octet salt.
	 * Linux rfc4543(gcm(aes)) 16-octet ICV; FreeBSD SADB_X_EALG_AESGMAC. */
	ALG_ENC(RCT_ALG_AES_GMAC, IKEV2TRANSF_ENCR_NULL_AUTH_AES_GMAC, 16, 4, PROTO_VARIABLE_KEYLEN, 0),
	ALG_ENC(RCT_ALG_AES_GMAC, IKEV2TRANSF_ENCR_NULL_AUTH_AES_GMAC, 24, 4, PROTO_VARIABLE_KEYLEN, 0),
	ALG_ENC(RCT_ALG_AES_GMAC, IKEV2TRANSF_ENCR_NULL_AUTH_AES_GMAC, 32, 4, PROTO_VARIABLE_KEYLEN, 0),
	/* IEEE_P1619_XTS_AES */
	{ 0 }
};

#define	ALG_HASH(rc, id, klen, gen)	{ (rc), (id), (klen), 0, 0, (void *(*)(void))(gen), 0 }

static struct algdef ikev2_transf_prf[] = {
	ALG_HASH(RCT_ALG_HMAC_MD5, IKEV2TRANSF_PRF_HMAC_MD5, 16, hmacmd5_new),
	ALG_HASH(RCT_ALG_HMAC_SHA1, IKEV2TRANSF_PRF_HMAC_SHA1, 20, hmacsha1_new),
	/* ALG_HASH( RCT_ALG_HMAC_TIGER, IKEV2TRANSF_PRF_HMAC_TIGER ), */
	ALG_HASH(RCT_ALG_AES_XCBC, IKEV2TRANSF_PRF_AES128_XCBC, 16, aesxcbcmac_new),
#ifdef WITH_SHA2
	ALG_HASH(RCT_ALG_HMAC_SHA2_256, IKEV2TRANSF_PRF_HMAC_SHA2_256,  256/8, hmacsha256_new),
	ALG_HASH(RCT_ALG_HMAC_SHA2_384, IKEV2TRANSF_PRF_HMAC_SHA2_384,  384/8, hmacsha384_new),
	ALG_HASH(RCT_ALG_HMAC_SHA2_512, IKEV2TRANSF_PRF_HMAC_SHA2_512,  512/8, hmacsha512_new),
#endif
	ALG_HASH(RCT_ALG_AES_CMAC, IKEV2TRANSF_PRF_AES128_CMAC, 16, aescmac_new),
	{0}
};

static struct algdef ikev2_transf_integr[] = {
	ALG_HASH(RCT_ALG_HMAC_MD5, IKEV2TRANSF_AUTH_HMAC_MD5_96, 16, hmacmd5_96_new),
	ALG_HASH(RCT_ALG_HMAC_SHA1, IKEV2TRANSF_AUTH_HMAC_SHA1_96, 20, hmacsha1_96_new),
	/* ALG_HASH( RCT_ALG_DES_MAC, IKEV2TRANSF_AUTH_DES_MAC ), */
	/* ALG_HASH( RCT_ALG_KPDK_MD5, IKEV2TRANSF_AUTH_KPDK_MD5 ), */
	ALG_HASH(RCT_ALG_AES_XCBC, IKEV2TRANSF_AUTH_AES_XCBC_96, 16, aesxcbcmac_96_new),
	/* HMAC_MD5_128 */
	/* HMAC_SHA1_160 */
	ALG_HASH(RCT_ALG_AES_CMAC, IKEV2TRANSF_AUTH_AES_CMAC_96, 16, aescmac_96_new),
	/* AES_128_GMAC */
	/* AES_192_GMAC */
	/* AES_256_GMAC */
#ifdef WITH_SHA2
	ALG_HASH(RCT_ALG_HMAC_SHA2_256, IKEV2TRANSF_AUTH_HMAC_SHA2_256_128, 256/8, hmacsha256_128_new),
	ALG_HASH(RCT_ALG_HMAC_SHA2_384, IKEV2TRANSF_AUTH_HMAC_SHA2_384_192, 384/8, hmacsha384_192_new),
	ALG_HASH(RCT_ALG_HMAC_SHA2_512, IKEV2TRANSF_AUTH_HMAC_SHA2_512_256, 512/8, hmacsha512_256_new),
#endif
	{0}
};

#define	ALG_DH(rc, id, def)			{ (rc), (id), 0, 0, 0, 0, (def) }

static struct algdef ikev2_transf_dh[] = {
	ALG_DH(RCT_ALG_MODP768, IKEV2TRANSF_DH_MODP768, &dh_modp768),
	ALG_DH(RCT_ALG_MODP1024, IKEV2TRANSF_DH_MODP1024, &dh_modp1024),
	/* ALG_DH( RCT_ALG_EC2N155,       IKEV2TRANSF_DH_EC2N155 ), */
	/* ALG_DH( RCT_ALG_EC2N185,       IKEV2TRANSF_DH_EC2N185 ), */
	ALG_DH(RCT_ALG_MODP1536, IKEV2TRANSF_DH_MODP1536, &dh_modp1536),
	ALG_DH(RCT_ALG_MODP2048, IKEV2TRANSF_DH_MODP2048, &dh_modp2048),
	ALG_DH(RCT_ALG_MODP3072, IKEV2TRANSF_DH_MODP3072, &dh_modp3072),
	ALG_DH(RCT_ALG_MODP4096, IKEV2TRANSF_DH_MODP4096, &dh_modp4096),
	ALG_DH(RCT_ALG_MODP6144, IKEV2TRANSF_DH_MODP6144, &dh_modp6144),
	ALG_DH(RCT_ALG_MODP8192, IKEV2TRANSF_DH_MODP8192, &dh_modp8192),
	ALG_DH(RCT_ALG_ECP256, IKEV2TRANSF_DH_ECP256, &dh_ecp256),
	ALG_DH(RCT_ALG_ECP384, IKEV2TRANSF_DH_ECP384, &dh_ecp384),
	ALG_DH(RCT_ALG_ECP521, IKEV2TRANSF_DH_ECP521, &dh_ecp521),
	ALG_DH(RCT_ALG_CURVE25519, IKEV2TRANSF_DH_CURVE25519, &dh_curve25519),
	ALG_DH(RCT_ALG_CURVE448, IKEV2TRANSF_DH_CURVE448, &dh_curve448),
	ALG_DH(RCT_ALG_MODP1024_160POS, IKEV2TRANSF_DH_MODP1024_160POS,
	    &dh_modp1024_160),
	ALG_DH(RCT_ALG_MODP2048_224POS, IKEV2TRANSF_DH_MODP2048_224POS,
	    &dh_modp2048_224),
	ALG_DH(RCT_ALG_MODP2048_256POS, IKEV2TRANSF_DH_MODP2048_256POS,
	    &dh_modp2048_256),
	ALG_DH(RCT_ALG_BRAINPOOL224, IKEV2TRANSF_DH_BRAINPOOL224,
	    &dh_brainpool224),
	ALG_DH(RCT_ALG_BRAINPOOL256, IKEV2TRANSF_DH_BRAINPOOL256,
	    &dh_brainpool256),
	ALG_DH(RCT_ALG_BRAINPOOL384, IKEV2TRANSF_DH_BRAINPOOL384,
	    &dh_brainpool384),
	ALG_DH(RCT_ALG_BRAINPOOL512, IKEV2TRANSF_DH_BRAINPOOL512,
	    &dh_brainpool512),
	/* MODP1024_160POS */
	/* MODP2048_224POS */
	/* MODP2048_256POS */
	/* ECP192 */
	/* ECP224 */
	{0}
};

/*
 * RFC 9370 ADDKE (Transform Type 6).  Transform IDs share the IANA
 * Transform Type 4 / Key Exchange Method registry: 35=ML-KEM-512,
 * 36=ML-KEM-768, 37=ML-KEM-1024 (draft-ietf-ipsecme-ikev2-mlkem-09).
 * No generator/definition: the additional exchange is ML-KEM, handled
 * by ikev2_addke_mlkem_* (EVP) in the IKE_FOLLOWUP_KE exchange, not
 * by the DH machinery.
 *
 * Only the three ML-KEM parameter sets are listed; the followup
 * crypto (ikev2_addke.c) and the IKE_FOLLOWUP_KE sizes support all
 * three (35=512, 36=768, 37=1024 per draft-ietf-ipsecme-ikev2-mlkem-09).
 */
#define	ALG_ADDKE(rc, id)		{ (rc), (id), 0, 0, 0, 0, 0 }

static struct algdef ikev2_transf_addke[] = {
	ALG_ADDKE(RCT_ALG_ADDKE_NONE, IKEV2TRANSF_ADDKE_NONE),
	ALG_ADDKE(RCT_ALG_MLKEM512, IKEV2TRANSF_ADDKE_MLKEM512),
	ALG_ADDKE(RCT_ALG_MLKEM768, IKEV2TRANSF_ADDKE_MLKEM768),
	ALG_ADDKE(RCT_ALG_MLKEM1024, IKEV2TRANSF_ADDKE_MLKEM1024),
	{0}
};

static int
is_alg_supported(rc_type alg, int keylen, struct algdef *def)
{
	const int BITS = 8;

	for (; def->racoon_code != 0; ++def) {
		if (alg == def->racoon_code &&
		    (KEYLEN(*def) * BITS == (size_t)keylen ||
		     (!IS_CONF_VARIABLE_KEYLEN(*def) && keylen == 0)) &&	/* keylen can be omitted if it is available from racoon code */
		    (def->generator != 0 || def->definition != 0)) {
			return TRUE;
		}
	}
	return FALSE;
}

/* the IKE encryptor a configured kmp_enc_alg resolves to (NULL: none) */
static struct encryptor_method *
ikev2_encr_method_of(rc_type alg, int keylen)
{
	struct algdef *def;
	const int BITS = 8;

	for (def = &ikev2_transf_encr[0]; def->racoon_code != 0; ++def) {
		if (alg == def->racoon_code &&
		    (keylen == 0 || KEYLEN(*def) * BITS == (size_t)keylen))
			return (struct encryptor_method *)def->definition;
	}
	return NULL;
}

static int
is_alg_variable_keylen(rc_type alg, struct algdef *def)
{
	for (; def->racoon_code != 0; ++def) {
		if (alg == def->racoon_code &&
		    IS_CONF_VARIABLE_KEYLEN(*def))
			return TRUE;
	}
	return FALSE;
}

static int
ikeconf_rcf_alg(unsigned int alg, struct algdef *def)
{
	for (; def->racoon_code != 0; ++def) {
		if (alg == def->racoon_code) {
			return def->transform_id;
		}
	}
	return 0;
}

/*
 * creates an encryptor based on negotiated proposal
 * code is ikev2 transform id, klen is key length in bits
 */
struct encryptor *
ikev2_encryptor_new(unsigned int code, size_t klen)
{
	struct encryptor_method *m;
	struct algdef *def;
	const int BITS = 8;

	for (def = &ikev2_transf_encr[0]; def->racoon_code != 0; ++def) {
		if (def->transform_id == code &&
		    def->definition != 0 &&
		    (klen == 0 || KEYLEN(*def) * BITS == klen)) {
			m = (struct encryptor_method *)def->definition;
			return encryptor_new(m);
		}
	}

	/* failed */
	if (klen == 0)
		plog(PLOG_PROTOERR, PLOGLOC, 0,
		     "unsupported encryption (transform code %d)\n", code);
	else
		plog(PLOG_PROTOERR, PLOGLOC, 0,
		     "unsupported encryption (transform code %d keylen %zu)\n",
		     code, klen);
	return 0;
}

/*
 * creates an authenticator based on negotiated proposal
 */
struct authenticator *
ikev2_authenticator_new(unsigned int code)
{
	struct algdef *def;

	if (code == 0)
		return auth_none_new();

	for (def = &ikev2_transf_integr[0]; def->racoon_code != 0; ++def) {
		if (def->transform_id == code && def->generator != 0) {
			struct keyed_hash *(*gen) (void);
			struct authenticator *auth;

			gen = (struct keyed_hash * (*)(void))def->generator;
			auth = keyedhash_authenticator(gen());
			if (!auth)
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "failed creating authenticator\n");
			return auth;
		}
	}
	plog(PLOG_PROTOERR, PLOGLOC, 0, "unsupported auth code %d\n", code);
	return 0;
}

/*
 * creates a prf based on negotiated proposal
 */
struct keyed_hash *
ikev2_prf_new(unsigned int code)
{
	struct algdef *def;

	for (def = &ikev2_transf_prf[0]; def->racoon_code != 0; ++def) {
		if (def->transform_id == code && def->generator != 0) {
			struct keyed_hash *(*gen) (void);
			struct keyed_hash *prf;

			gen = (struct keyed_hash * (*)(void))def->generator;
			prf = gen();
			if (!prf)
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "failed creating prf\n");
			return prf;
		}
	}
	plog(PLOG_PROTOERR, PLOGLOC, 0, "unsupported prf code %d\n", code);
	return 0;
}

/* find DH info by Transform ID */
struct algdef *
isakmp_dhinfo(unsigned int id, struct algdef *dhdef)
{
	int i;
	for (i = 0; dhdef[i].racoon_code != 0; ++i) {
		if (dhdef[i].transform_id == id) {
			return &dhdef[i];
		}
	}
	return 0;
}

struct algdef *
ikev2_dhinfo(unsigned int id)
{
	return isakmp_dhinfo(id, ikev2_transf_dh);
}

/* find DH info by Racoon conf code */
static struct algdef *
isakmp_conf_to_dhdef(rc_type code, struct algdef *dhdef)
{
	int i;
	for (i = 0; dhdef[i].racoon_code != 0; ++i) {
		if (code == dhdef[i].racoon_code)
			return &dhdef[i];
	}
	return 0;
}

struct algdef *
ikev2_conf_to_dhdef(rc_type code)
{
	return isakmp_conf_to_dhdef(code, ikev2_transf_dh);
}

/*
 * choose a dh group from config
 */
struct rc_alglist *
ike_conf_dhgrp(struct rcf_remote *conf, int version)
{
	struct rc_alglist *grp = 0;
	struct rcf_remote *def = 0;

	assert(conf != 0);
	if (rcf_default_head)
		def = rcf_default_head->remote;
	if (version == 1) {
		if (def && def->ikev1)
			grp = def->ikev1->kmp_dh_group;
		if (conf->ikev1 && conf->ikev1->kmp_dh_group)
			grp = conf->ikev1->kmp_dh_group;
	} else if (version == 2) {
		if (def && def->ikev2)
			grp = def->ikev2->kmp_dh_group;
		if (conf->ikev2 && conf->ikev2->kmp_dh_group)
			grp = conf->ikev2->kmp_dh_group;
	} else {
		return 0;
	}
	return grp;
}

/* construct new transform proppair */
static struct prop_pair *
transform_new(unsigned int type, unsigned int id, unsigned int keylen, int more)
{
	struct prop_pair *transform = 0;
	size_t trns_len;
	struct ikev2transform *trns;

	transform = proppair_new();
	if (!transform)
		goto fail;
	trns_len = sizeof(struct isakmp_pl_t);
	if (keylen > 0)
		trns_len += sizeof(struct ikev2attrib);
	trns = (struct ikev2transform *)racoon_malloc(trns_len);
	if (!trns)
		goto fail;
	trns->more = more;
	trns->reserved1 = 0;
	put_uint16(&trns->transform_length, trns_len);
	trns->transform_type = type;
	trns->reserved2 = 0;
	put_uint16(&trns->transform_id, id);
	if (keylen > 0) {
		struct ikev2attrib *attr;
		attr = (struct ikev2attrib *)(trns + 1);
		put_uint16(&attr->type,
			   IKEV2ATTRIB_SHORT | IKEV2ATTRIB_KEY_LENGTH);
		put_uint16(&attr->l_or_v, keylen);
	}

	transform->trns = (struct isakmp_pl_t *)trns;

	return transform;

      fail:
	if (transform)
		proppair_discard(transform);
	return 0;
}

/*
 * convert alglist to prop_pair
 * with IKEv2 transform ID space
 */
static struct prop_pair *
alg_to_proppair(struct rc_alglist *alg, int type,
		struct algdef *translation_table)
{
	struct prop_pair *head = 0, **tail = &head, *t;
	struct algdef *def;
	int code = 0;
	const int BITS = 8;

	if (alg->keylen) {
	/* explicit keylen: a single transform carrying that
	 * KEY_LENGTH attribute, its id from the matching row. */
	for (def = translation_table; def->racoon_code != 0; ++def) {
		if (alg->algtype != def->racoon_code)
			continue;
		if (KEYLEN(*def) * BITS == (size_t)alg->keylen) {
			code = def->transform_id;
			break;
		}
	}
	if (code == 0)
		code = ikeconf_rcf_alg(alg->algtype,
				       translation_table);
	plog(PLOG_DEBUG, PLOGLOC, NULL,
	     "alg_to_proppair: %s keylen=%d -> type=%d transform_id=%d\n",
	     rct2str(alg->algtype), alg->keylen, type, code);
		t = transform_new(type, code, alg->keylen, 0);
		if (!t)
			goto fail;
		*tail = t;
		return head;
	}

	/* No explicit keylen.  A variable-key-length algorithm offering
	 * several KEYLEN rows (aes_gcm -> AES-GCM-ICV16 128/192/256) must
	 * emit one transform per row so a peer offering ANY key length (e.g.
	 * the iOS default profile's AES-GCM-256 proposal) can match; the old
	 * code emitted only the first row (GCM-128) and fell back to AES-CBC
	 * for such peers.  Fixed algorithms emit a single transform with no
	 * KEY_LENGTH attribute, as before. */
	{
		int emitted = 0;
		for (def = translation_table; def->racoon_code != 0; ++def) {
			if (alg->algtype != def->racoon_code)
				continue;
			if (IS_PROTO_VARIABLE_KEYLEN(*def)) {
				t = transform_new(type, def->transform_id,
						   KEYLEN(*def) * BITS, 0);
				if (!t)
					goto fail;
				*tail = t;
				tail = &t->tnext;
				emitted = 1;
			} else if (!emitted) {
				t = transform_new(type, def->transform_id,
						   0, 0);
				if (!t)
					goto fail;
				*tail = t;
				tail = &t->tnext;
				emitted = 1;
			}
		}
		if (!emitted) {
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "unsupported algorithm %s\n",
				   rct2str(alg->algtype));
			return 0;
		}
	}
	return head;

      fail:
	if (head)
		proppair_discard(head);
	return 0;
}

/*
 * NSA "Securing IPsec Virtual Private Networks" (executive summary +
 * "Configuring IPsec Virtual Private Networks", CNSSP-15): warn when a
 * configured proposal would use an algorithm the guidance lists as
 * obsolete (DES/3DES, MD5, SHA-1, MODP 768/1024/1536).  The config-load
 * consistency check (ike_conf_depr_check) REFUSES such a proposal unless
 * allow_nsa_deprecated is on; reaching this proposal-build warn means the
 * switch is on and the offer is logged (PLOG_INTWARN) but still sent — a
 * downgrade surface an operator should clear.  See doc/nsa-ipsec-hardening.md.
 */
static int
nsa_deprecated_alg(const struct rc_alglist *alg)
{
	switch (alg->algtype) {
	case RCT_ALG_DES_CBC:
	case RCT_ALG_DES3_CBC:
	case RCT_ALG_HMAC_MD5:
	case RCT_ALG_MD5:
	case RCT_ALG_HMAC_SHA1:
	case RCT_ALG_SHA1:
	case RCT_ALG_MODP768:
	case RCT_ALG_MODP1024:
	case RCT_ALG_MODP1536:
		return 1;
	}
	return 0;
}

/*
 * RFC 8247 / RFC 8221 / RFC 9395: the RFC-class twin of the NSA warning
 * above, emitted at the same proposal-build point and keyed by the wire
 * codepoint (ike_deprecated.c) so the level and section are exact for the
 * protocol (IKE vs ESP vs AH).  ike_conf_check_consistency() has already
 * refused the config when allow_rfc_deprecated is off, so reaching here
 * means the operator explicitly allowed it.
 */
static void
rfc_deprecated_build_warn(int ctx, int type, unsigned int id, rc_type rct)
{
	struct ike_depr_info di;

	if (!(ike_depr_classify(ctx, (unsigned int)type, id, &di) &
	      IKE_DEPR_RFC))
		return;
	plog(PLOG_INTWARN, PLOGLOC, 0,
	     "configuring RFC-deprecated algorithm %s (%s %s %s) - remove the "
	     "suite (see doc/nsa-ipsec-hardening.md)\n",
	     rct2str(rct), ike_depr_ctx_str(ctx), di.rfc_cite,
	     ike_depr_level_str(di.rfc_level));
}

static struct prop_pair *
alglist_to_proppair(struct rc_alglist *alg, int type,
		    struct algdef *translation_table, int ctx)
{
	struct prop_pair *transform_head = 0;
	struct prop_pair *transform;
	struct prop_pair **tail;
	int num_alg;

	tail = &transform_head;
	for (num_alg = 0; alg != 0; ++num_alg, alg = alg->next) {
		if (nsa_deprecated_alg(alg))
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "configuring obsolete algorithm %s - remove the suite "
			     "(NSA/CNSSP-15; see doc/nsa-ipsec-hardening.md)\n",
			     rct2str(alg->algtype));
		rfc_deprecated_build_warn(ctx, type,
		    (unsigned int)ikeconf_rcf_alg(alg->algtype,
						  translation_table),
		    alg->algtype);
		transform = alg_to_proppair(alg, type, translation_table);
		if (!transform)
			goto fail;
		/* alg_to_proppair returns a chain (one transform per
		 * key-length row for variable-key-length algorithms);
		 * append the whole chain. */
		*tail = transform;
		while (transform->tnext)
			transform = transform->tnext;
		tail = &transform->tnext;
	}

	return transform_head;

      fail:
	if (transform_head)
		proppair_discard(transform_head);
	return 0;
}

/*
 * RFC 9370 multi-round ADDKE emission (addke_alg { mlkem512; mlkem768; }).
 *
 * Each configured additional key exchange is its own Transform Type:
 * ADDKE1=6, ADDKE2=7, ..., ADDKE7=12 (RFC 9370 §1.3 / IANA Transform Type
 * registry).  The number of ADDKE transform types in the proposal selects
 * the number of rounds, and each round's KE method is that type's transform
 * id.  Per §2.2.1 the rounds run in Transform Type order, so round r maps
 * to type ADDKE1+r and the r-th configured method.
 *
 * This is unlike the other transforms: ENCR/INTEG/DH offer alternatives of
 * one type linked on tnext.  ADDKE rounds are *distinct* types, so each
 * round is a separate prop_pair linked on `next`; there is exactly one
 * transform per round (no alternates).  The caller appends the returned
 * chain to the proposal's tail and the generic matcher/echo carries every
 * type through, so a proposal built from a multi-method addke_alg list
 * negotiates as many IKE_FOLLOWUP_KE rounds as there are methods.
 */
static struct prop_pair *
alglist_to_addke_proppair(struct rc_alglist *alg)
{
	struct prop_pair *head = 0, **tail = &head, *t;
	int code = 0;
	int round = 0;
	int seen[7];
	int i;

	for (; alg; ++round, alg = alg->next) {
		if (round >= 7) {
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			     "addke_alg: extra rounds past ADDKE7 ignored\n");
			break;
		}
		/* Round method: the transform id IS the KE method (RFC 9370
		 * s2.2.1: ADDKE transform ids share the Transform Type 4 /
		 * KE-method registry).  ML-KEM ids 35/36/37 come from the
		 * addke table; any classical DH group (ECP/ECP2/MODP/curve,
		 * e.g. ECP256=19, MODP2048=14, CURVE25519=31) is resolved
		 * from the DH table and runs a classical oakley DH round.
		 * This is what lets all 7 ADDKE types carry distinct methods
		 * and interoperate with strongSwan keX_ (RFC 9370 allows
		 * classical key exchanges in the multiple rounds). */
		code = ikeconf_rcf_alg(alg->algtype, &ikev2_transf_addke[0]);
		if (code == 0)
			code = ikeconf_rcf_alg(alg->algtype,
					       &ikev2_transf_dh[0]);
		if (code == 0) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			     "addke_alg: unsupported ADDKE algorithm %s\n",
			     rct2str(alg->algtype));
			goto fail;
		}
		/* RFC 9370 s2.2.1: a negotiated set never repeats a method,
		 * so a config listing one twice can only fail; reject it */
		for (i = 0; i < round; ++i) {
			if (seen[i] == code) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				     "addke_alg: %s listed more than once "
				     "(RFC 9370 s2.2.1)\n",
				     rct2str(alg->algtype));
				goto fail;
			}
		}
		seen[round] = code;
		if (nsa_deprecated_alg(alg))
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "configuring obsolete algorithm %s - remove the suite "
			     "(NSA/CNSSP-15; see doc/nsa-ipsec-hardening.md)\n",
			     rct2str(alg->algtype));
		rfc_deprecated_build_warn(IKE_DEPR_CTX_ESP,
		    IKEV2TRANSFORM_TYPE_ADDKE + round, (unsigned int)code,
		    alg->algtype);
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		     "addke_alg: round %d -> type %d method %d\n",
		     round, IKEV2TRANSFORM_TYPE_ADDKE + round, code);
		t = transform_new(IKEV2TRANSFORM_TYPE_ADDKE + round, code, 0, 0);
		if (!t)
			goto fail;
		*tail = t;
		tail = &t->next;
	}

	return head;

      fail:
	if (head)
		proppair_discard(head);
	return 0;
}

static int auth_alg_is_none(struct rc_alglist *auth_alg);

struct prop_pair **
ikev2_conf_to_proplist(struct rcf_remote *rminfo, isakmp_cookie_t spi)
{
	struct rcf_kmp *kmp;
	struct rcf_kmp *kmp_default;
	struct rc_alglist *alglist;
	struct prop_pair **result = 0;
	struct prop_pair **tail;
	size_t spi_size;
	struct isakmp_pl_p *prop;

	if (!rminfo)
		return 0;
	if (!rminfo->ikev2)
		return 0;

	kmp = rminfo->ikev2;

	kmp_default = 0;
	if (rcf_default_head && rcf_default_head->remote
	    && rcf_default_head->remote->ikev2)
		kmp_default = rcf_default_head->remote->ikev2;

	/*
	 * with current config syntax, only single proposal can be generated
	 */

	/*
	 *
	 * #1 --- Proto IKE
	 *          |
	 *          Transf-Transf-Transf----Transf
	 *          PRF    INTEG  ENCR     DH
	 *          MD5    SHA1   3DES     MODP1536
	 *          |      |       |       |
	 *          PRF    INTEG  ENCR     DH
	 *          SHA1   MD5    AESCBC   MODP1024
	 *
	 */

	result = proplist_new();
	if (!result)
		goto fail_nomem;

	result[1] = proppair_new();
	if (!result[1])
		goto fail_nomem;

	if (spi) {
		/* (draft-17)
		 * New initiator and responder SPIs are supplied in the SPI fields.
		 */
		spi_size = sizeof(isakmp_cookie_t);
	} else {
		spi_size = 0;	/* MUST be zero for IKE_SA negotiation */
	}
	prop = racoon_malloc(sizeof(struct isakmp_pl_p) + spi_size);
	if (!prop)
		goto fail_nomem;
	prop->p_no = 1;
	prop->proto_id = IKEV2PROPOSAL_IKE;
	prop->spi_size = spi_size;
	prop->num_t = 0;
	if (spi_size > 0)
		memcpy((uint8_t *)(prop + 1), spi, spi_size);

	result[1]->prop = prop;
	result[1]->trns = 0;

	tail = &result[1]->tnext;

	alglist = kmp->kmp_enc_alg;
	if (!alglist && kmp_default)
		alglist = kmp_default->kmp_enc_alg;
	if (!alglist)
		plog(PLOG_INTWARN, PLOGLOC, 0, "kmp_enc_alg list is empty\n");
	*tail = alglist_to_proppair(alglist,
				    IKEV2TRANSFORM_TYPE_ENCR,
				    &ikev2_transf_encr[0], IKE_DEPR_CTX_IKE);
	if (*tail)
		tail = &(*tail)->next;

	alglist = kmp->kmp_prf_alg;
	if (!alglist && kmp_default)
		alglist = kmp_default->kmp_prf_alg;
	if (!alglist)
		plog(PLOG_INTWARN, PLOGLOC, 0, "kmp_prf_alg list is empty\n");
	*tail = alglist_to_proppair(alglist,
				    IKEV2TRANSFORM_TYPE_PRF,
				    &ikev2_transf_prf[0], IKE_DEPR_CTX_IKE);
	if (*tail)
		tail = &(*tail)->next;

	alglist = kmp->kmp_hash_alg;
	if (!alglist && kmp_default)
		alglist = kmp_default->kmp_hash_alg;
	if (alglist && !auth_alg_is_none(alglist)) {
		*tail = alglist_to_proppair(alglist,
					    IKEV2TRANSFORM_TYPE_INTEGR,
					    &ikev2_transf_integr[0], IKE_DEPR_CTX_IKE);
		if (*tail)
			tail = &(*tail)->next;
	}

	alglist = kmp->kmp_dh_group;
	if (!alglist && kmp_default)
		alglist = kmp_default->kmp_dh_group;
	if (!alglist)
		plog(PLOG_INTWARN, PLOGLOC, 0, "kmp_dh_group list is empty\n");
	*tail = alglist_to_proppair(alglist,
				    IKEV2TRANSFORM_TYPE_DH,
				    &ikev2_transf_dh[0], IKE_DEPR_CTX_IKE);
	if (*tail)
		tail = &(*tail)->next;

	return result;

      fail:
	if (result)
		proplist_discard(result);
	return 0;

      fail_nomem:
	isakmp_log(0, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC, "failed allocating memory\n");
	goto fail;
}

/*
 * IPSEC config to proplist
 *
 * conf is a  linked list of struct rcf_ipsec
 */
struct prop_pair **
ikev2_ipsec_conf_to_proplist(struct ikev2_child_sa *child_sa,
			     int is_createchild)
{
	struct rcf_ipsec *conf;
	struct prop_pair **proplist = 0;
	int proposal_number;

	conf = child_sa->selector->pl->ips;

	proplist = proplist_new();
	if (!proplist)
		goto fail_nomem;
	for (proposal_number = 1; conf; ++proposal_number, conf = conf->next) {
		struct prop_pair **prop_tail;
		rc_type ext_sequence;
		int need_pfs;

		prop_tail = &proplist[proposal_number];

		IPSEC_CONF(ext_sequence, conf, ext_sequence, RCT_BOOL_OFF);
		/* ext_sequence on adds ESN_YES to the offer
		 * (ikev2_ipsec_sa_to_proplist); the negotiated value is
		 * lifted into the kernel SA (SADB_X_SAFLAGS_ESN /
		 * XFRM_STATE_ESN + XFRMA_REPLAY_ESN_VAL) at install. */
		/* need_pfs adds DH only to a CREATE_CHILD_SA offer.  IKE_AUTH
		 * carries no KE, so its SA payloads "cannot contain Transform
		 * Type 4 ... with any value other than NONE" (RFC 7296 s1.2);
		 * a strict peer (pluto) answers a DH-bearing SAi2 with
		 * NO_PROPOSAL_CHOSEN.  The rekey of the IKE_AUTH child adds
		 * the group itself (ikev2_rekey_childsa ->
		 * ikev2_child_add_rekey_dh).  ikeauth_child_dh on (default
		 * off) restores the Apple EnablePFS initiator shape. */
		need_pfs = is_createchild ||
		    (child_sa->is_initiator &&
		     child_sa->parent && child_sa->parent->rmconf &&
		     ikev2_need_pfs(child_sa->parent->rmconf) == RCT_BOOL_ON &&
		     ikev2_ikeauth_child_dh(child_sa->parent->rmconf) ==
		     RCT_BOOL_ON);
		if (conf->sa_ah) {
			*prop_tail = ikev2_ipsec_sa_to_proplist(child_sa,
								proposal_number,
								conf->sa_ah,
								IKEV2PROPOSAL_AH,
								need_pfs,
								ext_sequence);
			if (!*prop_tail)
				goto fail;
			prop_tail = &(*prop_tail)->next;
		}
		if (conf->sa_esp) {
			*prop_tail = ikev2_ipsec_sa_to_proplist(child_sa,
							proposal_number,
							conf->sa_esp,
							IKEV2PROPOSAL_ESP,
							need_pfs,
							ext_sequence);
			if (!*prop_tail)
				goto fail;
			/* RFC 9370 ADDKE on a CREATE_CHILD rekey: put the configured
			 * esp_addke_alg ADDKE transform(s) into OUR offer so the
			 * matcher can echo/select the peer's type-6 and the rekey
			 * actually runs the ML-KEM rounds.  Type-6 is CREATE_CHILD-
			 * only (never the IKE_AUTH child).  The initiator appends it
			 * via ikev2_child_maybe_reoffer_addke(); the responder had no
			 * path to OFFER ADDKE, so a matching peer's type-6 was dropped
			 * during selection (my_proposal held no ADDKE), addke_nrounds
			 * stayed 0 and the rekey fell back to a plain DH exchange --
			 * the ADDKE child-rekey rounds never ran on either seat. */
			if (is_createchild && !child_sa->is_initiator &&
			    conf->sa_esp) {
				struct rc_alglist *ka = NULL;
				struct prop_pair *pp = *prop_tail;
				struct prop_pair *chk;
				struct prop_pair **tt = &pp->tnext;
				int has_addke = 0;

				/* De-dup: ikev2_ipsec_sa_to_proplist already has
				 * its own gated ADDKE emit (is_initiator ||
				 * addke_nrounds > 0 || addke_unrequested on,
				 * ESTABLISHED only), and ikev2_child_maybe_reoffer_addke
				 * appends type-6 on the rekey path.  If this
				 * proposal already carries an ADDKE transform,
				 * do NOT add a second one -- with
				 * addke_unrequested on a responder could emit a
				 * duplicate type-6 to an ADDKE peer, which
				 * RFC 9370 s2.2.2 treats as a protocol error. */
				for (chk = pp->tnext; chk; chk = chk->next) {
					if (!chk->trns)
						continue;
					{
						unsigned int ty = ((struct ikev2transform *)
						    chk->trns)->transform_type;
						if (ty >= IKEV2TRANSFORM_TYPE_ADDKE &&
						    ty <= IKEV2TRANSFORM_TYPE_ADDKE + IKEV2_ADDKE_MAX_ROUND) {
							has_addke = 1;
							break;
						}
					}
				}
				SA_CONF(ka, conf->sa_esp, addke_alg, 0);
				if (ka && !has_addke) {
					while (*tt)
						tt = &(*tt)->next;
					*tt = alglist_to_addke_proppair(ka);
				}
			}
			prop_tail = &(*prop_tail)->next;
		}
	}

	return proplist;

      fail_nomem:
      fail:
	if (proplist)
		proplist_discard(proplist);
	return 0;
}

static int
auth_alg_is_none(struct rc_alglist *auth_alg)
{
	struct rc_alglist *a;

	if (!auth_alg)
		return 1;
	for (a = auth_alg; a; a = a->next) {
		if (a->algtype != RCT_ALG_NON_AUTH)
			return 0;
	}
	return 1;
}

/*
 * RFC 9370 ADDKE re-offer on a CREATE_CHILD rekey SA.  The initial IKE_AUTH
 * child is plain (type-6 is CREATE_CHILD-only), so a rekey that clones it
 * would carry no type-6 even to a peer that offered ADDKE; likewise the
 * responder's response echoes the peer's minimal proposal.  Both SAs are
 * packed by ikev2_construct_sa() straight from child_sa->my_proposal, so a
 * rekey never reaches the type-6 offer logic inside
 * ikev2_ipsec_sa_to_proplist().  Re-offer it here when this side is the
 * initiator or addke_unrequested is on (responder-driven), appending the
 * configured esp_addke_alg ADDKE transform to the finalized proposal.
 */
void
ikev2_child_maybe_reoffer_addke(struct ikev2_child_sa *child_sa)
{
	struct rcf_ipsec *conf;
	struct rcf_sa *proto_info;
	struct rc_alglist *addke_alg;
	struct prop_pair *tail, *p;

	if (!child_sa || !child_sa->my_proposal ||
	    !child_sa->my_proposal[1])
		return;
	if (!child_sa->parent ||
	    child_sa->parent->state != IKEV2_STATE_ESTABLISHED)
		return;
	/* gate: offer a type-6 when this side is the initiator of-record, when
	 * the peer actually offered ADDKE (ikev2_child_addke_mark populated
	 * addke_nrounds from its proposal), or when this sa explicitly drives
	 * responder-side ADDKE (addke_unrequested on). */
	if (!child_sa->is_initiator &&
	    !child_sa->addke_nrounds &&
	    !(child_sa->parent->rmconf &&
	      ikev2_addke_unrequested(child_sa->parent->rmconf) ==
	      RCT_BOOL_ON)) {
		isakmp_log(child_sa->parent, 0, 0, 0,
		    PLOG_DEBUG, PLOGLOC,
		    "reoffer-ADDKE: gate off (ini=%d nrounds=%d)\n",
		    child_sa->is_initiator, child_sa->addke_nrounds);
		return;
	}
	/* already carrying an ADDKE transform (any type ADDKE1..ADDKE7)? */
	for (p = child_sa->my_proposal[1]->tnext; p; p = p->next)
		if (p->trns &&
		    ((struct ikev2transform *)p->trns)->transform_type >=
			IKEV2TRANSFORM_TYPE_ADDKE &&
		    ((struct ikev2transform *)p->trns)->transform_type <=
			IKEV2TRANSFORM_TYPE_ADDKE + IKEV2_ADDKE_MAX_ROUND)
			return;
	/* find the sa block's esp_addke_alg and append it (multi-round) */
	for (conf = (child_sa->selector && child_sa->selector->pl)
		    ? child_sa->selector->pl->ips : NULL;
	     conf; conf = conf->next) {
		proto_info = conf->sa_esp;
		if (!proto_info)
			continue;
		SA_CONF(addke_alg, proto_info, addke_alg, 0);
		if (!addke_alg)
			continue;
		for (tail = child_sa->my_proposal[1]->tnext;
		     tail && tail->next; tail = tail->next)
			/* find end of the transform chain */;
		if (!tail)
			child_sa->my_proposal[1]->tnext =
			    alglist_to_addke_proppair(addke_alg);
		else
			tail->next =
			    alglist_to_addke_proppair(addke_alg);
		isakmp_log(child_sa->parent, 0, 0, 0,
		    PLOG_DEBUG, PLOGLOC,
		    "reoffer-ADDKE: appended type-6 after %p (ini=%d)\n",
		    (void *)tail, child_sa->is_initiator);
		return;
	}
}

/*
 * RFC 9370 s2.2.4 / RFC 7296 s1.3.3: a CHILD_SA rekey can run the ADDKE
 * rounds only when the CREATE_CHILD_SA carries a KE payload, i.e. when the
 * rekey proposal has a Transform Type 4 (DH).  ikev2_rekey_childsa() clones
 * the child's negotiated proposal, so a child negotiated without DH (the
 * IKE_AUTH child, which cannot carry KE - RFC 7296 s1.2) would be rekeyed
 * without DH forever and never get ML-KEM, even though the operator
 * configured esp_addke_alg for it.  When the sa block that produced this
 * child configures esp_addke_alg (an explicit request for post-quantum
 * keying of this child) and the clone has no DH transform, append the
 * configured kmp_dh_group - the same group set the need_pfs / CREATE_CHILD
 * path offers (ikev2_ipsec_sa_to_proplist).  A child without
 * esp_addke_alg is left exactly as negotiated (classic RFC 7296 behaviour:
 * a PFS-less child stays PFS-less unless need_pfs is set).
 * force: append it even without esp_addke_alg (the policy's
 * initial_child_ke asks for the IKE_AUTH child to get its own KE).
 * Returns 1 if a DH transform was appended, 0 otherwise.
 */
int
ikev2_child_add_rekey_dh(struct ikev2_child_sa *child_sa, int force)
{
	struct rcf_ipsec *conf;
	struct rcf_sa *proto_info;
	struct rc_alglist *addke_alg;
	struct prop_pair *tail, *p, *dh;
	int want = force ? 1 : 0;

	if (!child_sa || !child_sa->my_proposal ||
	    !child_sa->my_proposal[1] || !child_sa->parent ||
	    !child_sa->parent->rmconf)
		return 0;
	for (p = child_sa->my_proposal[1]->tnext; p; p = p->next)
		if (p->trns &&
		    ((struct ikev2transform *)p->trns)->transform_type ==
		    IKEV2TRANSFORM_TYPE_DH)
			return 0;	/* already PFS: keep the negotiated group */
	for (conf = (child_sa->selector && child_sa->selector->pl)
		    ? child_sa->selector->pl->ips : NULL;
	     conf && !want; conf = conf->next) {
		proto_info = conf->sa_esp ? conf->sa_esp : conf->sa_ah;
		if (!proto_info)
			continue;
		SA_CONF(addke_alg, proto_info, addke_alg, 0);
		if (addke_alg)
			want = 1;
	}
	if (!want)
		return 0;
	dh = alglist_to_proppair(ike_conf_dhgrp(child_sa->parent->rmconf,
						IKEV2_MAJOR_VERSION),
				 IKEV2TRANSFORM_TYPE_DH, &ikev2_transf_dh[0], IKE_DEPR_CTX_ESP);
	if (!dh) {
		isakmp_log(child_sa->parent, 0, 0, 0, PLOG_INTERR, PLOGLOC,
			   "rekey-DH: failed converting kmp_dh_group\n");
		return 0;
	}
	for (tail = child_sa->my_proposal[1]->tnext;
	     tail && tail->next; tail = tail->next)
		/* find end of the transform chain */;
	if (!tail)
		child_sa->my_proposal[1]->tnext = dh;
	else
		tail->next = dh;
	isakmp_log(child_sa->parent, 0, 0, 0, PLOG_DEBUG, PLOGLOC,
		   "rekey-DH: %s; appended kmp_dh_group "
		   "to the DH-less rekey proposal so KE+ADDKE can run\n",
		   force ? "initial_child_ke or need_pfs" :
		   "esp_addke_alg configured");
	return 1;
}

/*
 * Policy setting initial_child_ke (off | immediate | childless): how the
 * first child of a policy gets keying material of its own.  RFC 7296 s1.2
 * keys the IKE_AUTH child from SKEYSEED without a KE, and RFC 9370 s2.2.2
 * forbids additional key exchanges in IKE_AUTH, so a post-quantum child
 * needs a CREATE_CHILD_SA: "immediate" rekeys the IKE_AUTH child right after
 * it is installed, "childless" negotiates it with CREATE_CHILD_SA after an
 * RFC 6023 childless IKE_AUTH (falling back to "immediate" when the peer did
 * not advertise CHILDLESS_IKEV2_SUPPORTED).  Unset reads as off.
 */
rc_type
ikev2_initial_child_ke(struct ikev2_child_sa *child_sa)
{
	if (!child_sa || !child_sa->selector || !child_sa->selector->pl)
		return RCT_ICKE_OFF;
	switch (child_sa->selector->pl->initial_child_ke) {
	case RCT_ICKE_IMMEDIATE:
	case RCT_ICKE_CHILDLESS:
		return child_sa->selector->pl->initial_child_ke;
	default:
		return RCT_ICKE_OFF;
	}
}

#ifdef WITH_ADDKE
/*
 * RFC 9370 ADDKE offer on the INITIAL IKE_SA (and an IKE_SA-rekey
 * CREATE_CHILD request): append the ADDKE round transforms to proplist[1].
 * The IKE_SA proposal is built by ikev2_conf_to_proplist (not
 * child_sa->my_proposal), so this reuses that shape;
 * ikev2_transf_addke lives here.
 *
 * The round methods come from the remote's IKE-level `addke_alg` list
 * (ikev2_addke_offer -> rcf_kmp.addke_offer): each configured method is
 * its own Transform Type ADDKE1..ADDKE7 (types 6..6+N-1), so an iked
 * INITIATOR offers a multi-round initial IKE_SA exactly like a PQC client
 * (e.g. iOS [37,36]).  When unset, the historical behaviour is preserved:
 * offer a single round-1 ML-KEM-768 type-6 so existing single-round rows
 * are unchanged.  Returns 1 if the ADDKE transform(s) are present
 * (appended or already there), 0 on missing proposal / nomem.
 */
/*
 * RFC 7296 s3.3.6 backward compatibility: a responder with no counterpart
 * for a Transform Type (a pre-ADDKE peer, or a matcher without ADDKE such
 * as libreswan 5.4.1) MUST consider the whole proposal carrying that
 * unknown type unacceptable, and can only fall back to "other proposals in
 * the same SA payload ... processed as usual".  So an ADDKE initiator that
 * wants to interoperate with such a peer MUST also carry a SECOND, identical
 * IKE proposal WITHOUT the ADDKE transforms (RFC 9370 s2.2.5: "two types of
 * proposals ... one with and another one without ADDKE Transform Types").
 * Build that plain clone into proplist[2]; idempotent (proplist[2] already
 * set -> no-op).  A clone/nomem failure only forfeits the pre-ADDKE
 * fallback; the ADDKE-carrying proposal #1 is unaffected, so ADDKE-capable
 * peers still negotiate the hybrid round.
 */
static void
ikev2_add_plain_proposal2(struct prop_pair **proplist)
{
	struct prop_pair *clone, *prev, *cand;

	if (!proplist || !proplist[1] || proplist[2])
		return;
	clone = proppair_clone(proplist[1]);
	if (!clone) {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		     "ikesa-addke offer: plain proposal-2 clone failed "
		     "(no pre-ADDKE fallback)\n");
		return;
	}
	/* Drop the ADDKE transform-type groups (types 6..6+max-round, the
	 * append-only tail of the ->next chain) from the clone. */
	prev = clone;
	cand = clone->tnext;
	while (cand) {
		struct ikev2transform *t =
		    (struct ikev2transform *)cand->trns;
		struct prop_pair *nxt = cand->next;
		if (t && t->transform_type >= IKEV2TRANSFORM_TYPE_ADDKE &&
		    t->transform_type <= IKEV2TRANSFORM_TYPE_ADDKE +
				       IKEV2_ADDKE_MAX_ROUND) {
			unsigned int gtype = t->transform_type;
			/* capture gtype BEFORE proppair_discard -- reading
			 * t->transform_type in the plog after the free is a
			 * use-after-free (observable as garbage in the log) */
			if (prev == clone)
				clone->tnext = nxt;
			else
				prev->next = nxt;
			cand->next = 0;
			proppair_discard(cand);
			plog(PLOG_DEBUG, PLOGLOC, NULL,
			     "ikesa-addke offer: plain proposal-2 dropped "
			     "ADDKE type %u\n", gtype);
		} else {
			prev = cand;
		}
		cand = nxt;
	}
	if (clone->prop)
		clone->prop->p_no = 2;	/* clone inherited p_no=1 */
	proplist[2] = clone;
	plog(PLOG_DEBUG, PLOGLOC, NULL,
	     "ikesa-addke offer: added plain proposal #2 (no ADDKE) for "
	     "pre-ADDKE responders (RFC 7296 s3.3.6)\n");
}

int
ikev2_maybe_offer_ikesa_addke(struct rcf_remote *conf,
			      struct prop_pair **proplist)
{
	struct prop_pair *tail, *chain;
	struct rc_alglist def;
	struct rc_alglist def2;
	struct rc_alglist *offer = 0;

	if (!proplist || !proplist[1]) {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		     "ikesa-addke offer: no proplist[1]\n");
		return 0;
	}
	/* already carries at least one ADDKE type (6..12)? don't re-add. */
	for (tail = proplist[1]->tnext; tail; tail = tail->next)
		if (tail->trns && ((struct ikev2transform *)tail->trns)->
		    transform_type >= IKEV2TRANSFORM_TYPE_ADDKE &&
		    ((struct ikev2transform *)tail->trns)->transform_type <=
		    IKEV2TRANSFORM_TYPE_ADDKE + IKEV2_ADDKE_MAX_ROUND)
			return 1;

	offer = ikev2_addke_offer(conf);
	/* addke_alg { none; }: the operator explicitly opted out of ADDKE
	 * on the INITIAL IKE_SA -- offer NO ADDKE (skip both the configured
	 * methods and the single-round ML-KEM-768 default).  This is the
	 * per-remote escape hatch a plain-IKEv2 interop (e.g. a libreswan
	 * peer with no ADDKE in its exact-match proposal set) needs; the
	 * global default stays "offer ML-KEM-768 when unset". */
	if (offer && offer->algtype == RCT_ALG_ADDKE_NONE) {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		     "ikesa-addke offer: addke_alg { none; } -- no ADDKE on the initial IKE_SA\n");
		return 0;
	}
	if (offer) {
		/* config-driven multi-round offer: one transform per method,
		 * types ADDKE1..ADDKE7.  The RFC 9370 s2.2.1
		 * no-duplicate-method check (distinct method per round) lives
		 * inside alglist_to_addke_proppair. */
		chain = alglist_to_addke_proppair(offer);
		if (!chain) {
			plog(PLOG_DEBUG, PLOGLOC, NULL,
			     "ikesa-addke offer: addke_alg build failed\n");
			return 0;
		}
		if (proplist[1]->tnext) {
			for (tail = proplist[1]->tnext; tail && tail->next;
			     tail = tail->next)
				;
			tail->next = chain;
		} else
			proplist[1]->tnext = chain;
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		     "ikesa-addke offer: appended addke_alg rounds (types "
		     "6..6+N-1)\n");
		ikev2_add_plain_proposal2(proplist);
		return 1;
	}

	/* default: single round-1 ML-KEM-768 WITH an explicit NONE option
	 * (RFC 9370 s2.2.1).  ADDKE1 = { ML-KEM-768, NONE } lets a responder
	 * with no local ML-KEM (e.g. a PQC-off libreswan/strongSwan) select
	 * NONE and negotiate plain IKEv2 instead of answering
	 * NO_PROPOSAL_CHOSEN, while a PQC-capable peer selects ML-KEM-768 and
	 * runs the hybrid round. */
	memset(&def, 0, sizeof(def));
	memset(&def2, 0, sizeof(def2));
	def.algtype = RCT_ALG_MLKEM768;
	def2.algtype = RCT_ALG_ADDKE_NONE;
	def.next = &def2;
	tail = alglist_to_proppair(&def, IKEV2TRANSFORM_TYPE_ADDKE,
				   &ikev2_transf_addke[0], IKE_DEPR_CTX_IKE);
	if (!tail) {
		plog(PLOG_DEBUG, PLOGLOC, NULL,
		     "ikesa-addke offer: alglist_to_proppair failed\n");
		return 0;
	}
	if (proplist[1]->tnext) {
		for (chain = proplist[1]->tnext; chain && chain->next;
		     chain = chain->next)
			;
		chain->next = tail;
	} else
		proplist[1]->tnext = tail;
	plog(PLOG_DEBUG, PLOGLOC, NULL,
	     "ikesa-addke offer: appended type-6 (prop %p tnext %p)\n",
	     (void *)proplist[1], (void *)proplist[1]->tnext);
	ikev2_add_plain_proposal2(proplist);
	return 1;
}
#endif

static struct prop_pair *
ikev2_ipsec_sa_to_proplist(struct ikev2_child_sa *child_sa,
			   int proposal_number,
			   struct rcf_sa *proto_info,
			   int proto_id, int need_pfs, rc_type esn)
{
	const size_t ipsec_spi_size = sizeof(uint32_t);
	struct prop_pair *prop_head;
	struct isakmp_pl_p *prop;
	struct prop_pair **tail;
	struct rc_alglist *enc_alg;
	struct rc_alglist *auth_alg;
	struct rc_alglist *addke_alg;
	/* struct rc_alglist * comp_alg; */

	prop_head = proppair_new();
	if (!prop_head)
		goto fail_nomem;

	prop = racoon_calloc(1, sizeof(struct isakmp_pl_p) + ipsec_spi_size);
	if (!prop)
		goto fail_nomem;

	prop->h.len = htons(sizeof(struct isakmp_pl_p) + ipsec_spi_size);
	prop->p_no = proposal_number;
	prop->proto_id = proto_id;
	prop->spi_size = ipsec_spi_size;
	prop->num_t = 0;	/* will be set when packing the packet */
	put_uint32(prop + 1, proto_info->spi);

	prop_head->prop = prop;

	tail = &prop_head->tnext;	/* link to tnext */

	SA_CONF(enc_alg, proto_info, enc_alg, 0);
	if (enc_alg) {
		*tail = alglist_to_proppair(enc_alg,
					    IKEV2TRANSFORM_TYPE_ENCR,
					    &ikev2_transf_encr[0], proto_id == IKEV2PROPOSAL_AH ?
					    IKE_DEPR_CTX_AH : IKE_DEPR_CTX_ESP);
		if (!*tail) {
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "failed converting enc_alg to proposal\n");
			goto fail;
		}
		tail = &(*tail)->next;	/* link to next */
	}

	SA_CONF(auth_alg, proto_info, auth_alg, 0);
	if (auth_alg && !auth_alg_is_none(auth_alg)) {
		*tail = alglist_to_proppair(auth_alg,
					    IKEV2TRANSFORM_TYPE_INTEGR,
					    &ikev2_transf_integr[0], proto_id == IKEV2PROPOSAL_AH ?
					    IKE_DEPR_CTX_AH : IKE_DEPR_CTX_ESP);
		if (!*tail) {
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "failed converting auth_alg to proposal\n");
			goto fail;
		}
		tail = &(*tail)->next;
	}

#ifdef WITH_ADDKE
	/*
	 * RFC 9370 ADDKE: when the sa block configures an addke
	 * algorithm (esp_addke_alg { mlkem768; }), our own proposal
	 * carries the additional key exchange transform.  Neither RFC
	 * 7296 (which says receivers MUST NOT reject on payload order,
	 * s2.5) nor RFC 9370 mandates a position for the ADDKE type
	 * within a proposal -- the only ordering requirement is that
	 * the ADDKE exchanges themselves run in Transform Type order
	 * (rfc9370 s2.2.1).  We place it after INTEG, before the DH
	 * group, matching the peers we interoperate with (iOS);
	 * matchers are type-keyed so any position would work.  With
	 * the transform in MINE the generic matcher selects it and
	 * echoes it back in the response SA; there is no special-casing
	 * in ikev2_compare/match_transforms.
	 */
	SA_CONF(addke_alg, proto_info, addke_alg, 0);
	/* RFC 9370 s2.2: type-6 (ADDKE) is a CREATE_CHILD exchange over an
	 * ESTABLISHED IKE_SA only — never offered on the initial IKE_AUTH child
	 * (parent state INI_/RES_IKE_AUTH_*, pre-ESTABLISHED).  And the responder
	 * MUST NOT emit a type-6 the peer never offered: RFC 9370 selects ADDKE
	 * by the INITIATOR including the transform; echoing it into the response
	 * when the request lacked it makes a peer that *does* read type-6 reply
	 * with IKE_FOLLOWUP_KE for which we have no pending ADDKE state ->
	 * STATE_NOT_FOUND -> peer DELETE IKE_SA.  Offer it only when this side is
	 * the initiator (its own request carries it) or the peer offered ADDKE
	 * (ikev2_child_addke_mark populated addke_nrounds from the offer). */
	if (proto_info->addke_alg &&
	    child_sa->parent &&
	    child_sa->parent->state == IKEV2_STATE_ESTABLISHED &&
	    (child_sa->is_initiator ||
	     child_sa->addke_nrounds > 0 ||
	     (child_sa->parent->rmconf &&
	      ikev2_addke_unrequested(child_sa->parent->rmconf) == RCT_BOOL_ON))) {
		*tail = alglist_to_addke_proppair(proto_info->addke_alg);
		if (!*tail) {
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "failed converting addke_alg to proposal\n");
			goto fail;
		}
		tail = &(*tail)->next;
	}
#endif

	if (need_pfs) {
		*tail = alglist_to_proppair(ike_conf_dhgrp(child_sa->parent->rmconf,
							   IKEV2_MAJOR_VERSION),
					    IKEV2TRANSFORM_TYPE_DH,
					    &ikev2_transf_dh[0], IKE_DEPR_CTX_ESP);
		if (!*tail) {
			isakmp_log(0, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "failed converting kmp_dh_group\n");
			goto fail;
		}
		tail = &(*tail)->next;
	}

	/*
	 * RFC 7296 §3.3.2: ESN_YES and ESN_NO are alternatives of one
	 * transform type, linked on tnext (same as variable-keylen
	 * ciphers).  Linking them on next makes the matcher emit both
	 * and the later ESN_NO clears the flag the kernel needs.
	 * YES is first so a peer that offered YES selects it.
	 */
	if (esn == RCT_BOOL_ON) {
		*tail = transform_new(IKEV2TRANSFORM_TYPE_ESN,
				      IKEV2TRANSF_ESN_YES, 0,
				      IKEV2TRANSFORM_MORE);
		if (!*tail)
			goto fail_nomem;
		tail = &(*tail)->tnext;
	}
	*tail = transform_new(IKEV2TRANSFORM_TYPE_ESN,
			      IKEV2TRANSF_ESN_NO, 0,
			      IKEV2TRANSFORM_LAST);
	if (!*tail)
		goto fail_nomem;
	tail = &(*tail)->next;

	return prop_head;

      fail_nomem:
	isakmp_log(0, 0, 0, 0,
		   PLOG_INTERR, PLOGLOC,
		   "memory allocation failure\n");
      fail:
	proppair_discard(prop_head);
	return 0;
}

/*
 * Transform ID value to RCF id
 */
static struct algdef *
ikeconf_find_alg(unsigned int id, struct algdef *def)
{
	for (; def->racoon_code != 0; ++def) {
		if (def->transform_id == id)
			return def;
	}
	return 0;
}

int
ikev2_encr_keylen_bits(unsigned int transform_id, int keylen_attr)
{
	struct algdef *alg;

	/* An explicit IKEv2 KEY_LENGTH attribute is authoritative
	 * (it is in bits).  Absent one (or 0), the algorithm row's
	 * default KEYLEN (bytes -> bits) is the effective strength.
	 * Used by the NDcPP FCS_IPSEC_EXT.1.12 parent>=child gate. */
	if (keylen_attr > 0)
		return keylen_attr;
	alg = ikeconf_find_alg(transform_id, &ikev2_transf_encr[0]);
	if (!alg)
		return 0;
	return (int)(KEYLEN(*alg) * 8);
}

int
ikev2_proposal_to_ipsec(struct ikev2_child_sa *child_sa,
			struct ikev2_child_param *child_param,
			struct prop_pair *proposal,
			int (*apply_func)(struct ikev2_child_sa *, struct rcpfk_msg *, void *),
			void *data)
{
	struct rcpfk_msg param;
	struct prop_pair *proto;
	int i;
	int err;
	static int header_order[] = {
		IKEV2PROPOSAL_AH,
		IKEV2PROPOSAL_ESP
	};
	const int BITS = 8;

	memset(&param, 0, sizeof(param));

	/*
	 * param fields assigned here:
	 * seq, samode, (reqid,) ul_proto,
	 * spi, satype, enctype, enckey, enckeylen, authtype, authkey, authkeylen,
	 *
	 * not assigned here (apply_func need to assign them if necessary):
	 * sa_src, pref_src, sa_dst, pref_dst,
	 * so, wsize, saflags, lft_hard_time, lft_hard_bytes, lft_soft_time, lft_soft_bytes
	 */

	param.seq = child_sa->sadb_request.seqno;

	/* for X_EXT_SA2 */
	param.samode = child_param->use_transport_mode ?
	    RCT_IPSM_TRANSPORT : RCT_IPSM_TUNNEL;
	param.reqid = child_sa->selector->reqid;	/* ??? */

	param.ul_proto = child_sa->selector->upper_layer_protocol;

	/*
	 * (draft-17)
	 * If multiple IPsec protocols are negotiated, keying material is
	 * taken in the order in which the protocol headers will appear in
	 * the encapsulated packet.
	 */

	for (i = 0; (size_t)i < ARRAYLEN(header_order); ++i) {
		struct ikev2proposal *prop = 0;
		struct prop_pair *t;

		/* find the proposal for the protocol */
		for (proto = proposal; proto; proto = proto->next) {
			prop = (struct ikev2proposal *)proto->prop;
			if (prop->protocol_id == header_order[i])
				break;
		}
		if (!proto)
			continue;

		assert(prop != 0);
		if (prop->spi_size != sizeof(uint32_t)) {
			/* shouldn't happen */
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "shouldn't happen (spi_size != 4)\n");
			goto fail;
		}

		param.spi = *(uint32_t *)(prop + 1);
		param.enctype = 0;
		param.authtype = RCT_ALG_NON_AUTH;
		param.enckeylen = param.authkeylen = 0;
		param.enckey = param.authkey = 0;

		switch (prop->protocol_id) {
		case IKEV2PROPOSAL_ESP:
			param.satype = RCT_SATYPE_ESP;
			break;
		case IKEV2PROPOSAL_AH:
			param.satype = RCT_SATYPE_AH;
			break;
		default:
			/* unexpected */
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "unexpected prop->protocol_id (%d)\n",
				   prop->protocol_id);
			break;
		}

		for (t = proto->tnext; t; t = t->next) {
			struct ikev2transform *trns;
			struct isakmp_data *attr;
			size_t attr_bytes;
			size_t alen;
			uint16_t keylen;
			struct algdef *alg;

			if (t->tnext != 0) {
				/* shouldn't happen; only one should have been singled out */
				isakmp_log(child_sa->parent, 0, 0, 0,
					   PLOG_INTERR, PLOGLOC,
					   "shouldn't happen (%p != 0)\n",
					   t->tnext);
			}
			trns = (struct ikev2transform *)t->trns;
			attr = (struct isakmp_data *)(trns + 1);

			/* scan attributes */
			keylen = 0;
			for (attr_bytes = get_uint16(&trns->transform_length) -
				 sizeof(struct ikev2transform);
			     attr_bytes > 0;
			     attr_bytes -= alen) {
				assert(attr_bytes >= sizeof(struct ikev2attrib));
				switch (get_uint16(&attr->type)) {
				case IKEV2ATTRIB_KEY_LENGTH | IKEV2ATTRIB_SHORT:
					keylen = get_uint16(&attr->lorv);
					break;
				default:
					/* shoundn't happen */
					isakmp_log(child_sa->parent, 0, 0, 0,
						   PLOG_INTERR, PLOGLOC,
						   "unexpected attr type (%d)\n",
						   get_uint16(&attr->type));
					break;
				}
				alen = ISAKMP_ATTRIBUTE_TOTALLENGTH(attr);
				attr = ISAKMP_NEXT_ATTRIB(attr);
			}

			/* convert transform type */
			switch (trns->transform_type) {
			case IKEV2TRANSFORM_TYPE_ENCR:
				alg = ikeconf_find_alg(get_uint16(&trns->transform_id),
						       &ikev2_transf_encr[0]);
				if (!alg) {
					isakmp_log(child_sa->parent, 0, 0, 0,
						   PLOG_INTERR, PLOGLOC,
						   "ENCR transform_id %u not in table\n",
						   get_uint16(&trns->transform_id));
					goto fail;
				}
				param.enctype = alg->racoon_code;
				isakmp_log(child_sa->parent, 0, 0, 0,
					   PLOG_DEBUG, PLOGLOC,
					   "child ENCR transform_id=%u -> rcf=%u (%s) "
					   "wire_keylen=%u\n",
					   get_uint16(&trns->transform_id),
					   alg->racoon_code, rct2str(alg->racoon_code),
					   keylen);
				/* RFC 7296 s3.3.5 / RFC 2451 s2.2: RC5, CAST,
				 * Blowfish default to 128 bits when the
				 * KEY_LENGTH attribute is omitted */
				if (IS_PROTO_VARIABLE_KEYLEN(*alg) && keylen == 0 &&
				    (alg->racoon_code == RCT_ALG_RC5_CBC ||
				     alg->racoon_code == RCT_ALG_CAST128_CBC ||
				     alg->racoon_code == RCT_ALG_BLOWFISH_CBC))
					keylen = 128;
				if (IS_PROTO_VARIABLE_KEYLEN(*alg)) {
					if (keylen == 0)
						isakmp_log(child_sa->parent, 0,
							   0, 0, PLOG_INTWARN,
							   PLOGLOC,
							   "keylen == 0 for variable key-length cipher (%s)\n",
							   rct2str(alg->racoon_code));
					if (keylen % BITS != 0)
						isakmp_log(child_sa->parent, 0,
							   0, 0, PLOG_INTWARN,
							   PLOGLOC,
							   "keylen %d is not multiple of 8\n",
							   keylen);
					param.enckeylen = keylen / BITS;
				} else {
					if (keylen > 0)
						isakmp_log(child_sa->parent, 0,
							   0, 0, PLOG_INTWARN,
							   PLOGLOC,
							   "keylen (%d) specified to fixed-length key cipher (%s)\n",
							   keylen,
							   rct2str(alg->racoon_code));
					param.enckeylen = KEYLEN(*alg);
				}

				/* AES-CTR requires extra bytes */
				param.enckeylen += alg->nonce_len;
				break;

			case IKEV2TRANSFORM_TYPE_INTEGR:
				alg = ikeconf_find_alg(get_uint16
						       (&trns->transform_id),
						       &ikev2_transf_integr[0]);
				if (!alg)
					goto fail;
				/* so far, no variable-key-length algorithm is defined */
				if (keylen > 0) {
					isakmp_log(child_sa->parent, 0, 0, 0,
						   PLOG_INTWARN, PLOGLOC,
						   "keylen (%d) specified to fixed-length key MAC (%s)\n",
						   keylen,
						   rct2str(alg->racoon_code));
				}
				param.authtype = alg->racoon_code;
				param.authkeylen = alg->keylen;
				break;
			case IKEV2TRANSFORM_TYPE_DH:
				break;
			case IKEV2TRANSFORM_TYPE_ESN:
				if (get_uint16(&trns->transform_id) == IKEV2TRANSF_ESN_YES) {
					/* RFC 7296 §3.3.2 / RFC 4303 §2.2.1.
					 * Prefer YES if both appear: a later
					 * ESN_NO must not clear a selected YES. */
					child_sa->esn = 1;
					TRACE((PLOGLOC, "negotiated Extended Sequence "
					      "Number = YES\n"));
				} else if (!child_sa->esn) {
					child_sa->esn = 0;
					TRACE((PLOGLOC, "negotiated Extended Sequence "
					      "Number = NO\n"));
				}
				break;
			default:
				/* unsupported */
				isakmp_log(child_sa->parent, 0, 0, 0,
					   PLOG_INTWARN, PLOGLOC,
					   "unexpected transform type (%d)\n",
					   trns->transform_type);
				break;
			}
		}

		/* then apply the function */
		if ((err = apply_func(child_sa, &param, data)) != 0) {
			isakmp_log(child_sa->parent, 0, 0, 0,
				   PLOG_INTERR, PLOGLOC,
				   "sadb error (%d)\n", err);
			goto fail;
		}
	}
	return 0;

      fail:
	return -1;
}

/*
 * Check Configuration consistency
 */
#ifdef IKEV1
static int
oakley_encdef_doi_keylen(rc_type type, int keylen)
{
	int klen;

	switch (type) {
	case RCT_ALG_AES128_CBC:
		klen = 128;
		break;
	case RCT_ALG_AES192_CBC:
		klen = 192;
		break;
	case RCT_ALG_AES256_CBC:
		klen = 256;
		break;
	default:
		klen = keylen;
		break;
	}
	return alg_oakley_encdef_keylen(alg_oakley_encdef_doi(type), klen);
}
#endif

#ifdef IKEV1
static void ike_conf_check_deprecated_ikev1(struct rcf_remote *, int,
					    const char *, int *, int *);

/* check ikev1 clause of remote section of configuration */
static void
ike_conf_check_ikev1(struct rcf_remote *rmconf, int *err, int *warn,
		     int is_default_clause)
{
	struct rcf_kmp *kmp;
	char *rm_index;
	struct rc_alglist *kmp_auth_method;

	if (is_default_clause)
		rm_index = strdup("(default)");
	else {
		const char *ri = rc_vmem2str(rmconf->rm_index);
		/* strdup(NULL) crashes; ri NULL on scratch OOM (RB-03) */
		rm_index = strdup(ri ? ri : "");
	}

	kmp = rmconf->ikev1;

	if (is_default_clause) {
		if (!kmp)
			goto done;
	} else {
		if (!kmp) {
			if (ike_acceptable_kmp(rmconf) & RCF_ALLOW_IKEV1) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev1 is in acceptable_kmp but there's no ikev1 definition\n",
				     rm_index);
			}
			goto done;
		}

		if (!kmp->peers_ipaddr
		    || !kmp->peers_ipaddr->a.ipaddr) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "remote %s ikev1 lacks peers_ipaddr\n",
			     rm_index);
		}

		switch (ikev1_exchange_mode(rmconf)) {
		case RCT_EXM_MAIN:
			break;
		case RCT_EXM_AGG:
		case RCT_EXM_BASE:
		default:
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "remote %s ikev1 exchange_mode %s not supported\n",
			     rm_index, rct2str(ikev1_exchange_mode(rmconf)));
			break;
		}

		IKEV1_CONF(kmp_auth_method, rmconf, kmp_auth_method, 0);
		if (kmp_auth_method == 0) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "remote %s lacks kmp_auth_method\n",
			     rm_index);
		}
		if (kmp_auth_method->next) {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "remote %s ikev1 kmp_auth_method has multiple entries, only the first one is used.\n",
			     rm_index);
		}

		if (ikev1_exchange_mode(rmconf) == RCT_EXM_MAIN
		    && kmp_auth_method->algtype == RCT_ALG_PSK) {
			struct rc_idlist *id;

			for (id = kmp->peers_id; id; id = id->next) {
				if (id->idtype != RCT_IDT_IPADDR) {
					++*err;
					plog(PLOG_INTERR, PLOGLOC, 0,
					     "remote %s ikev1 peers_id must"
					     " be type ipaddr when using"
					     " exchange_mode main and"
					     " kmp_auth_method psk\n",
					     rm_index);
				}
			}
		}
	}

#define	UNSUPPORTED(x)	do {						\
				if (kmp->x) {				\
					++*warn;			\
 					plog(PLOG_INTWARN, PLOGLOC, 0,	\
					     "remote %s ikev1 %s configuration field support is unimplemented, ignored\n", \
					     rm_index, #x);		\
				}					\
 			} while (0)

	UNSUPPORTED(selector_check);
	UNSUPPORTED(random_padlen);
	UNSUPPORTED(max_padlen);
	UNSUPPORTED(max_retry_to_send);
	UNSUPPORTED(kmp_sa_nego_time_limit);
	UNSUPPORTED(peers_kmp_port);
#ifndef HAVE_GSSAPI
	UNSUPPORTED(my_gssapi_id);
#endif

#undef UNSUPPORTED

	/*
	 * HERMES_NONCE_CONFIG Q2/Q5: RFC 2409 s5 -- "The length of nonce
	 * payload MUST be between 8 and 256 bytes inclusive."  nonce_size
	 * is in bytes (eay_set_random(len)); 0 means the default (16).
	 * Without this check a negative value became a ~4 GiB request.
	 */
	if (kmp->nonce_size != 0
	    && (kmp->nonce_size < 8 || kmp->nonce_size > 256)) {
		++*err;
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "remote %s ikev1 nonce size (%d) is out of spec "
		     "(RFC 2409 s5: 8..256 bytes)\n",
		     rm_index, kmp->nonce_size);
	}

	if (!ikev1_kmp_enc_alg(rmconf)) {
		++*err;
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "remote %s ikev1 section lacks kmp_enc_alg\n",
		     rm_index);
	} else {
		struct rc_alglist *enc;

		for (enc = ikev1_kmp_enc_alg(rmconf); enc; enc = enc->next) {
			if (alg_oakley_encdef_doi(enc->algtype) == -1) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev1 section, kmp_enc_alg %s is not supported\n",
				     rm_index, rct2str(enc->algtype));
			} else if (oakley_encdef_doi_keylen(enc->algtype, enc->keylen) == -1) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev1 section, kmp_enc_alg %s keylen %d is not supported\n",
				     rm_index, rct2str(enc->algtype),
				     enc->keylen);
			}
		}

	}

	if (!ikev1_kmp_hash_alg(rmconf)) {
		++*err;
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "remote %s ikev1 section lacks kmp_hash_alg\n",
		     rm_index);
	} else {
		struct rc_alglist *hash;

		for (hash = ikev1_kmp_hash_alg(rmconf); hash; hash = hash->next) {
			if (alg_oakley_hashdef_doi(hash->algtype) == -1) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev1 section, kmp_hash_alg %s is not supported\n",
				     rm_index, rct2str(hash->algtype));
			}
		}
	}

	if (kmp->kmp_prf_alg) {
		++*warn;
		plog(PLOG_INTWARN, PLOGLOC, 0,
		     "remote %s ikev1 section, kmp_prf_alg is not used for ikev1, ignored\n",
		     rm_index);
	}

	if (!ikev1_kmp_dh_group(rmconf)) {
		++*err;
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "remote %s ikev1 section lacks kmp_dh_group\n",
		     rm_index);
	} else {
		struct rc_alglist *dh;

		for (dh = ikev1_kmp_dh_group(rmconf); dh; dh = dh->next) {
			if (alg_oakley_dhdef_doi(dh->algtype) == -1) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev1 section, kmp_dh_group %s is not supported\n",
				     rm_index, rct2str(dh->algtype));
			}
		}
	}

	ike_conf_check_deprecated_ikev1(rmconf, is_default_clause, rm_index,
					err, warn);

    done:
	free(rm_index);
}
#endif

/*
 * Negotiation-time enforcement of allow_nsa_deprecated /
 * allow_rfc_deprecated.  The config check keeps disallowed transforms
 * out of OUR proposals, but the matcher also carries peer-only types into
 * the selected suite (RFC 9370 ADDKE rounds, ikev2_match_transforms), and
 * a peer response or a stored ticket is not our proposal at all.  So every
 * received SA payload is filtered here before matching: a disallowed
 * alternative is removed (the peer's other alternatives stay selectable);
 * a proposal left with no alternative for some transform type is dropped
 * whole (the responder then picks a later proposal or answers
 * NO_PROPOSAL_CHOSEN; an initiator treats the response as unmatched).
 */
int
ikev2_depr_refused(struct rcf_remote *rm, int ctx, unsigned int type,
		   unsigned int id, struct ike_depr_info *di)
{
	unsigned int cl = ike_depr_classify(ctx, type, id, di);
	int refused = 0;

	if ((cl & IKE_DEPR_NSA) &&
	    ikev2_allow_nsa_deprecated(rm) == RCT_BOOL_OFF)
		refused |= IKE_DEPR_NSA;
	if ((cl & IKE_DEPR_RFC) &&
	    ikev2_allow_rfc_deprecated(rm) == RCT_BOOL_OFF)
		refused |= IKE_DEPR_RFC;
	return refused;
}

void
ikev2_depr_log_refusal(int refused, const char *what,
		       const struct ike_depr_info *di, int ctx)
{
	if (refused & IKE_DEPR_NSA)
		plog(PLOG_PROTOWARN, PLOGLOC, 0,
		     "%s: %s is NSA-deprecated (CNSSP-15) and "
		     "allow_nsa_deprecated is off - not selectable\n",
		     what, di->name ? di->name : "?");
	if (refused & IKE_DEPR_RFC)
		plog(PLOG_PROTOWARN, PLOGLOC, 0,
		     "%s: %s is RFC-deprecated (%s %s %s) and "
		     "allow_rfc_deprecated is off - not selectable\n",
		     what, di->name ? di->name : "?", ike_depr_ctx_str(ctx),
		     di->rfc_cite ? di->rfc_cite : "-",
		     ike_depr_level_str(di->rfc_level));
}

#ifdef IKEV1
static rc_type depr_switch_v1(struct rcf_remote *, int, int);

/* IKEv1 negotiation-time check of one codepoint under the ikev1 clause's
 * switches of rm (NULL: the default clause).  Returns the refused class
 * mask and logs it; 0 = selectable. */
int
ikev1_depr_check(struct rcf_remote *rm, int ctx, unsigned int type,
		 unsigned int id, const char *what)
{
	struct ike_depr_info di;
	unsigned int cl = ike_depr_classify(ctx, type, id, &di);
	int refused = 0;

	if ((cl & IKE_DEPR_NSA) &&
	    depr_switch_v1(rm, rm == NULL, 0) == RCT_BOOL_OFF)
		refused |= IKE_DEPR_NSA;
	if ((cl & IKE_DEPR_RFC) &&
	    depr_switch_v1(rm, rm == NULL, 1) == RCT_BOOL_OFF)
		refused |= IKE_DEPR_RFC;
	if (refused)
		ikev2_depr_log_refusal(refused, what, &di, ctx);
	return refused;
}
#endif

static int
depr_proto_ctx(const struct prop_pair *proto)
{
	if (!proto->prop)
		return IKE_DEPR_CTX_IKE;
	switch (proto->prop->proto_id) {
	case IKEV2PROPOSAL_AH:
		return IKE_DEPR_CTX_AH;
	case IKEV2PROPOSAL_ESP:
		return IKE_DEPR_CTX_ESP;
	default:
		return IKE_DEPR_CTX_IKE;
	}
}

int
ikev2_proplist_filter_deprecated(struct rcf_remote *rm,
				 struct prop_pair **proplist)
{
	int pno, removed = 0;

	if (!proplist)
		return 0;
	for (pno = 0; pno < MAXPROPPAIRLEN; ++pno) {
		struct prop_pair *proto;
		int drop = 0;

		if (!proplist[pno])
			continue;
		for (proto = proplist[pno]; proto; proto = proto->next) {
			int ctx = depr_proto_ctx(proto);
			struct prop_pair **tp = &proto->tnext;

			while (*tp) {
				struct prop_pair *head = *tp;
				struct prop_pair *nexttype = head->next;
				struct prop_pair *keep = NULL, **kp = &keep;
				struct prop_pair *a, *an;

				for (a = head; a; a = an) {
					struct ikev2transform *t =
					    (struct ikev2transform *)a->trns;
					struct ike_depr_info di;
					int refused = 0;
					char what[96];

					an = a->tnext;
					a->tnext = NULL;
					a->next = NULL;
					if (t)
						refused = ikev2_depr_refused(rm,
						    ctx, t->transform_type,
						    get_uint16(&t->transform_id),
						    &di);
					if (!refused) {
						*kp = a;
						kp = &a->tnext;
						continue;
					}
					snprintf(what, sizeof(what),
					    "peer proposal #%d %s %s id %u",
					    pno, ike_depr_ctx_str(ctx),
					    ike_depr_type_str(t->transform_type),
					    get_uint16(&t->transform_id));
					ikev2_depr_log_refusal(refused, what,
					    &di, ctx);
					++removed;
					proppair_discard(a);
				}
				if (!keep) {
					drop = 1;
					*tp = nexttype;
					continue;
				}
				keep->next = nexttype;
				*tp = keep;
				tp = &keep->next;
			}
		}
		if (drop) {
			plog(PLOG_PROTOWARN, PLOGLOC, 0,
			     "peer proposal #%d: every offered alternative of a "
			     "transform type is deprecated and disallowed - "
			     "proposal not selectable\n", pno);
			proppair_discard(proplist[pno]);
			proplist[pno] = NULL;
		}
	}
	return removed;
}

/* A negotiated IKE SA rebuilt without a fresh proposal match (RFC 5723
 * ticket, restart restore): refuse it when any transform is disallowed. */
int
ikev2_isakmpsa_deprecated_refused(struct rcf_remote *rm,
				  const struct ikev2_isakmpsa *sa,
				  const char *what)
{
	struct ike_depr_info di;
	int r, any = 0;
	struct {
		unsigned int type;
		int id;
	} t[5];
	int i;

	if (!sa)
		return 0;
	t[0].type = IKE_DEPR_T_ENCR;	t[0].id = sa->encr;
	t[1].type = IKE_DEPR_T_PRF;	t[1].id = sa->prf;
	t[2].type = IKE_DEPR_T_INTEG;	t[2].id = sa->integr;
	t[3].type = IKE_DEPR_T_KE;
	t[3].id = sa->dhdef ? (int)sa->dhdef->transform_id : 0;
	t[4].type = IKEV2TRANSFORM_TYPE_ADDKE;	t[4].id = sa->addke;
	for (i = 0; i < 5; ++i) {
		if (t[i].id <= 0)
			continue;
		r = ikev2_depr_refused(rm, IKE_DEPR_CTX_IKE, t[i].type,
				       (unsigned int)t[i].id, &di);
		if (r) {
			ikev2_depr_log_refusal(r, what, &di, IKE_DEPR_CTX_IKE);
			any = 1;
		}
	}
	return any;
}

/*
 * Deprecated-transform config check (doc/nsa-ipsec-hardening.md s8).
 * Classifies one configured algorithm by its wire codepoint
 * (ike_deprecated.c) and, per class, either warns (switch on: usable)
 * or counts a configuration error (switch off: iked refuses to load
 * the config, so a disallowed transform can never be offered or armed).
 */
static void
ike_conf_depr_check(const char *where, const char *field, int ctx,
		    unsigned int type, unsigned int id, const char *algname,
		    rc_type allow_nsa, rc_type allow_rfc, int *err, int *warn)
{
	struct ike_depr_info di;
	unsigned int cl;

	cl = ike_depr_classify(ctx, type, id, &di);
	if (cl & IKE_DEPR_NSA) {
		if (allow_nsa == RCT_BOOL_OFF) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "%s %s %s is NSA-deprecated (CNSSP-15) and "
			     "allow_nsa_deprecated is off - refusing the "
			     "configuration\n", where, field, algname);
		} else {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "%s %s %s is NSA-deprecated (CNSSP-15) - allowed by "
			     "allow_nsa_deprecated on; remove the suite (see "
			     "doc/nsa-ipsec-hardening.md)\n",
			     where, field, algname);
		}
	}
	if (cl & IKE_DEPR_RFC) {
		if (allow_rfc == RCT_BOOL_OFF) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "%s %s %s is RFC-deprecated (%s %s %s) and "
			     "allow_rfc_deprecated is off - refusing the "
			     "configuration\n", where, field, algname,
			     ike_depr_ctx_str(ctx), di.rfc_cite,
			     ike_depr_level_str(di.rfc_level));
		} else {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "%s %s %s is RFC-deprecated (%s %s %s) - allowed by "
			     "allow_rfc_deprecated on; %s (see "
			     "doc/nsa-ipsec-hardening.md)\n", where, field,
			     algname, ike_depr_ctx_str(ctx), di.rfc_cite,
			     ike_depr_level_str(di.rfc_level),
			     type == IKE_DEPR_T_V1_PROTO ?
			     "migrate the remote to IKEv2" :
			     "remove the suite");
		}
	}
}

static void
ike_conf_depr_check_list(const char *where, const char *field, int ctx,
			 int type, struct rc_alglist *list,
			 struct algdef *table, struct algdef *table2,
			 rc_type allow_nsa, rc_type allow_rfc, int *err,
			 int *warn)
{
	struct rc_alglist *alg;
	int id;

	for (alg = list; alg; alg = alg->next) {
		if (alg->algtype == RCT_ALG_NON_AUTH)
			continue;
		id = ikeconf_rcf_alg(alg->algtype, table);
		if (id == 0 && table2)
			id = ikeconf_rcf_alg(alg->algtype, table2);
		if (id == 0)
			continue;	/* unsupported: reported elsewhere */
		ike_conf_depr_check(where, field, ctx, (unsigned int)type,
				    (unsigned int)id, rct2str(alg->algtype),
				    allow_nsa, allow_rfc, err, warn);
	}
}

static int
rct_enc_is_aead(rc_type t)
{
	switch (t) {
	case RCT_ALG_AES_GCM:
	case RCT_ALG_AES_GCM8:
	case RCT_ALG_AES_GCM12:
	case RCT_ALG_AES_CCM:
	case RCT_ALG_AES_CCM8:
	case RCT_ALG_AES_CCM16:
	case RCT_ALG_AES_GMAC:
	case RCT_ALG_CHACHA20_POLY1305:
		return 1;
	default:
		return 0;
	}
}

/* effective switch values for a remote (default clause -> builtin) */
static rc_type
depr_switch(struct rcf_remote *rm, int is_default_clause, int rfc)
{
	struct rcf_kmp *kmp;
	rc_type v;

	if (!rm) {		/* policy without a remote: the default clause */
		rm = rcf_default_head ? rcf_default_head->remote : NULL;
		is_default_clause = 1;
	}
	kmp = rm ? rm->ikev2 : NULL;
	if (is_default_clause) {
		v = kmp ? (rfc ? kmp->allow_rfc_deprecated
			       : kmp->allow_nsa_deprecated) : 0;
		if (!v)
			v = rfc ? ikev2_default_values.allow_rfc_deprecated
				: ikev2_default_values.allow_nsa_deprecated;
		return v;
	}
	return rfc ? ikev2_allow_rfc_deprecated(rm)
		   : ikev2_allow_nsa_deprecated(rm);
}

/* IKE side: kmp_enc/prf/hash/dh, auth method, signature hash policy */
static void
ike_conf_check_deprecated_ikev2(struct rcf_remote *rm, int is_default_clause,
				const char *rm_index, int *err, int *warn)
{
	struct rcf_kmp *kmp = rm->ikev2;
	rc_type an = depr_switch(rm, is_default_clause, 0);
	rc_type ar = depr_switch(rm, is_default_clause, 1);
	struct rc_alglist *enc, *prf, *hash, *dh, *auth, *a;
	char where[256];

	snprintf(where, sizeof(where), "remote %s ikev2", rm_index);
	if (is_default_clause) {
		enc = kmp->kmp_enc_alg;
		prf = kmp->kmp_prf_alg;
		hash = kmp->kmp_hash_alg;
		dh = kmp->kmp_dh_group;
		auth = kmp->kmp_auth_method;
	} else {
		enc = ikev2_kmp_enc_alg(rm);
		prf = ikev2_kmp_prf_alg(rm);
		hash = ikev2_kmp_hash_alg(rm);
		dh = ikev2_kmp_dh_group(rm);
		auth = ikev2_kmp_auth_method(rm);
	}
	ike_conf_depr_check_list(where, "kmp_enc_alg", IKE_DEPR_CTX_IKE,
	    IKE_DEPR_T_ENCR, enc, &ikev2_transf_encr[0], NULL, an, ar, err,
	    warn);
	ike_conf_depr_check_list(where, "kmp_prf_alg", IKE_DEPR_CTX_IKE,
	    IKE_DEPR_T_PRF, prf, &ikev2_transf_prf[0], NULL, an, ar, err,
	    warn);
	ike_conf_depr_check_list(where, "kmp_hash_alg", IKE_DEPR_CTX_IKE,
	    IKE_DEPR_T_INTEG, hash, &ikev2_transf_integr[0], NULL, an, ar,
	    err, warn);
	/* kmp_dh_group also keys child PFS and the CREATE_CHILD KE: the
	 * type-4 registry entry is context-independent (RFC 8247 s2.4). */
	ike_conf_depr_check_list(where, "kmp_dh_group", IKE_DEPR_CTX_IKE,
	    IKE_DEPR_T_KE, dh, &ikev2_transf_dh[0], NULL, an, ar, err, warn);

	for (a = auth; a; a = a->next) {
		switch (a->algtype) {
		case RCT_ALG_DSS:
			ike_conf_depr_check(where, "kmp_auth_method",
			    IKE_DEPR_CTX_IKE, IKE_DEPR_T_AUTH_METHOD, 3,
			    rct2str(a->algtype), an, ar, err, warn);
			break;
		case RCT_ALG_RSASIG:
			/* RFC 7427 off pins AUTH method 1, which iked signs
			 * with a SHA-1 DigestInfo (RFC 7296 s3.8 interop) */
			if ((is_default_clause ?
			     kmp->offer_sig_hash_algorithms :
			     ikev2_offer_sig_hash_algorithms(rm)) ==
			    RCT_BOOL_OFF)
				ike_conf_depr_check(where,
				    "kmp_auth_method (offer_sig_hash_algorithms off)",
				    IKE_DEPR_CTX_IKE, IKE_DEPR_T_SIG_LEGACY, 1,
				    rct2str(a->algtype), an, ar, err, warn);
			break;
		default:
			break;
		}
	}
}

#ifdef IKEV1
/* IKEv1 auth method -> RFC 2409 class 3 base value: the hybrid and XAUTH
 * DSS variants sign with DSS too. */
int
ikev1_depr_authmethod(int am)
{
	switch (am) {
#ifdef ENABLE_HYBRID
	case OAKLEY_ATTR_AUTH_METHOD_HYBRID_DSS_I:
	case OAKLEY_ATTR_AUTH_METHOD_HYBRID_DSS_R:
	case OAKLEY_ATTR_AUTH_METHOD_XAUTH_DSSSIG_I:
	case OAKLEY_ATTR_AUTH_METHOD_XAUTH_DSSSIG_R:
		return OAKLEY_ATTR_AUTH_METHOD_DSSSIG;
#endif
	default:
		return am;
	}
}

/* effective ikev1-clause switch values: the remote's own ikev1 clause
 * (a per-remote override), else the default clause's, else builtin */
static rc_type
depr_switch_v1(struct rcf_remote *rm, int is_default_clause, int rfc)
{
	struct rcf_kmp *kmp;
	rc_type v;

	if (!rm || is_default_clause) {
		rm = rcf_default_head ? rcf_default_head->remote : NULL;
		kmp = rm ? rm->ikev1 : NULL;
		v = kmp ? (rfc ? kmp->allow_rfc_deprecated
			       : kmp->allow_nsa_deprecated) : 0;
		if (!v)
			v = rfc ? ikev2_default_values.allow_rfc_deprecated
				: ikev2_default_values.allow_nsa_deprecated;
		return v;
	}
	return rfc ? ikev1_allow_rfc_deprecated(rm)
		   : ikev1_allow_nsa_deprecated(rm);
}

/* one IKEv1 Phase 1 list: RCT code -> RFC 2409 App A value by DOI map */
static void
ike_conf_depr_check_v1list(const char *where, const char *field,
			   unsigned int type, struct rc_alglist *list,
			   int (*doi)(rc_type), rc_type an, rc_type ar,
			   int *err, int *warn)
{
	struct rc_alglist *a;
	int id;

	for (a = list; a; a = a->next) {
		id = doi(a->algtype);
		if (id <= 0)
			continue;	/* unsupported: reported elsewhere */
		if (type == IKE_DEPR_T_V1_AUTH)
			id = ikev1_depr_authmethod(id);
		ike_conf_depr_check(where, field, IKE_DEPR_CTX_IKEV1, type,
				    (unsigned int)id, rct2str(a->algtype), an,
				    ar, err, warn);
	}
}

/* a remote that can negotiate IKEv1: it has an ikev1 clause and its
 * acceptable_kmp (own or inherited) is unset or lists ikev1 */
int
ikev1_remote_speaks_ikev1(struct rcf_remote *rm)
{
	uint acc;

	if (!rm || !rm->ikev1)
		return 0;
	acc = ike_acceptable_kmp(rm);
	return !acc || (acc & RCF_ALLOW_IKEV1);
}

/* IKEv1 side of a remote, under its ikev1 clause's switches:
 *  - the protocol itself (RFC 9395 s3): RFC-class, so a remote that can
 *    speak IKEv1 needs allow_rfc_deprecated on -- set in that remote's
 *    ikev1 clause it is a per-remote override that opens nothing on any
 *    other remote, nor on this remote's ikev2 clause;
 *  - Phase 1 kmp_enc/hash_alg, kmp_dh_group (also the Phase 2 PFS group)
 *    and kmp_auth_method, each classified on its own (3DES also needs
 *    allow_nsa_deprecated). */
static void
ike_conf_check_deprecated_ikev1(struct rcf_remote *rm, int is_default_clause,
				const char *rm_index, int *err, int *warn)
{
	struct rcf_kmp *kmp = rm->ikev1;
	rc_type an = depr_switch_v1(rm, is_default_clause, 0);
	rc_type ar = depr_switch_v1(rm, is_default_clause, 1);
	struct rc_alglist *enc, *hash, *dh, *auth;
	char where[256];

	if (!is_default_clause && !ikev1_remote_speaks_ikev1(rm))
		return;
	snprintf(where, sizeof(where), "remote %s ikev1", rm_index);
	if (is_default_clause) {
		enc = kmp->kmp_enc_alg;
		hash = kmp->kmp_hash_alg;
		dh = kmp->kmp_dh_group;
		auth = kmp->kmp_auth_method;
	} else {
		enc = ikev1_kmp_enc_alg(rm);
		hash = ikev1_kmp_hash_alg(rm);
		dh = ikev1_kmp_dh_group(rm);
		auth = ikev1_kmp_auth_method(rm);
		ike_conf_depr_check(where, "acceptable_kmp", IKE_DEPR_CTX_IKEV1,
		    IKE_DEPR_T_V1_PROTO, 1, "ikev1", an, ar, err, warn);
	}
	ike_conf_depr_check_v1list(where, "kmp_enc_alg", IKE_DEPR_T_V1_ENC,
	    enc, alg_oakley_encdef_doi, an, ar, err, warn);
	ike_conf_depr_check_v1list(where, "kmp_hash_alg", IKE_DEPR_T_V1_HASH,
	    hash, alg_oakley_hashdef_doi, an, ar, err, warn);
	ike_conf_depr_check_v1list(where, "kmp_dh_group", IKE_DEPR_T_KE,
	    dh, alg_oakley_dhdef_doi, an, ar, err, warn);
	ike_conf_depr_check_v1list(where, "kmp_auth_method",
	    IKE_DEPR_T_V1_AUTH, auth, alg_oakley_authdef_doi, an, ar, err,
	    warn);
}
#endif

static struct rcf_remote *
ike_conf_remote_of_policy(struct rcf_policy *policy)
{
	struct rcf_remote *r;

	if (!policy || !policy->rm_index)
		return NULL;
	for (r = rcf_remote_head; r; r = r->next)
		if (r->rm_index && rc_vmemcmp(policy->rm_index, r->rm_index) == 0)
			return r;
	return NULL;
}

/* child side: esp/ah enc + auth, esp_addke_alg, RFC 8221 s6 AUTH_NONE.
 * ikev1 != 0: the IKEv1 Phase 2 view of the same SA -- the ikev1
 * clause's switches, the RFC 2407 s4.5 auth attribute codepoints, no
 * ADDKE. */
static void
ike_conf_check_deprecated_sa(struct rcf_sa *sa, struct rcf_remote *rm,
			     int ikev1, int *err, int *warn)
{
	rc_type an, ar, proto;
	struct rc_alglist *enc = NULL, *auth = NULL, *addke = NULL, *a;
	int ctx, has_non_aead = 0;
	char where[256];

	if (!sa)
		return;
#ifdef IKEV1
	if (ikev1) {
		an = depr_switch_v1(rm, rm == NULL, 0);
		ar = depr_switch_v1(rm, rm == NULL, 1);
	} else
#endif
	{
		an = depr_switch(rm, rm == NULL, 0);
		ar = depr_switch(rm, rm == NULL, 1);
	}
	SA_CONF(proto, sa, sa_protocol, 0);
	if (proto == RCT_SATYPE_ESP)
		ctx = IKE_DEPR_CTX_ESP;
	else if (proto == RCT_SATYPE_AH)
		ctx = IKE_DEPR_CTX_AH;
	else
		return;
	SA_CONF(enc, sa, enc_alg, 0);
	SA_CONF(auth, sa, auth_alg, 0);
	SA_CONF(addke, sa, addke_alg, 0);
	snprintf(where, sizeof(where), "sa %s%s",
		 sa->sa_index ? rc_vmem2str(sa->sa_index) : "(default)",
		 ikev1 ? " (ikev1)" : "");

#ifdef IKEV1
	if (ikev1) {
		/* RFC 2407 s4.4.4 ESP transform IDs are the IKEv2 type-1
		 * codepoints; the s4.5 auth attribute numbers its own way */
		if (ctx == IKE_DEPR_CTX_ESP)
			for (a = enc; a; a = a->next)
				if (alg_ipsec_encdef_doi(a->algtype) > 0)
					ike_conf_depr_check(where,
					    "esp_enc_alg", ctx, IKE_DEPR_T_ENCR,
					    (unsigned int)alg_ipsec_encdef_doi(
						a->algtype),
					    rct2str(a->algtype), an, ar, err,
					    warn);
		for (a = auth; a; a = a->next)
			if (a->algtype != RCT_ALG_NON_AUTH &&
			    alg_ipsec_hmacdef_doi(a->algtype) > 0)
				ike_conf_depr_check(where,
				    ctx == IKE_DEPR_CTX_ESP ? "esp_auth_alg" :
				    "ah_auth_alg", ctx, IKE_DEPR_T_V1_P2AUTH,
				    (unsigned int)alg_ipsec_hmacdef_doi(
					a->algtype),
				    rct2str(a->algtype), an, ar, err, warn);
		goto combo;
	}
#endif
	if (ctx == IKE_DEPR_CTX_ESP)
		ike_conf_depr_check_list(where, "esp_enc_alg", ctx,
		    IKE_DEPR_T_ENCR, enc, &ikev2_transf_encr[0], NULL, an, ar,
		    err, warn);
	ike_conf_depr_check_list(where, ctx == IKE_DEPR_CTX_ESP ?
	    "esp_auth_alg" : "ah_auth_alg", ctx, IKE_DEPR_T_INTEG, auth,
	    &ikev2_transf_integr[0], NULL, an, ar, err, warn);
	ike_conf_depr_check_list(where, "esp_addke_alg", ctx,
	    IKE_DEPR_T_KE, addke, &ikev2_transf_addke[0], &ikev2_transf_dh[0],
	    an, ar, err, warn);

#ifdef IKEV1
    combo:
#endif
	/* RFC 8221 s6: AUTH_NONE only with an AEAD cipher */
	if (ctx == IKE_DEPR_CTX_ESP && auth && auth_alg_is_none(auth)) {
		for (a = enc; a; a = a->next)
			if (!rct_enc_is_aead(a->algtype))
				has_non_aead = 1;
		if (has_non_aead)
			ike_conf_depr_check(where, "esp_auth_alg", ctx,
			    IKE_DEPR_T_COMBO, 1,
			    "non_auth with a non-AEAD esp_enc_alg", an, ar,
			    err, warn);
	}
}

/* check ikev2 clause of remote section in configuration */
static void
ike_conf_check_ikev2(struct rcf_remote *rmconf, int *err, int *warn,
		     int is_default_clause)
{
	struct rc_alglist *alg;
	struct rcf_kmp *kmp;
	char *rm_index;

	if (is_default_clause)
		rm_index = strdup("(default)");
	else {
		const char *ri = rc_vmem2str(rmconf->rm_index);
		/* strdup(NULL) crashes; ri NULL on scratch OOM (RB-03) */
		rm_index = strdup(ri ? ri : "");
	}

	kmp = rmconf->ikev2;
	if (is_default_clause) {
		if (!kmp)
			goto done;
	} else {
		struct rc_idlist *my_id;
		struct rc_alglist *kmp_auth_method;

		if (!kmp) {
			if (ike_acceptable_kmp(rmconf) & RCF_ALLOW_IKEV2) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 is in acceptable_kmp but there's no ikev2 definition\n",
				     rm_index);
			}
			goto done;
		}

		IKEV2_CONF(my_id, rmconf, my_id, 0);
		if (!my_id) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "remote %s ikev2 section lacks my_id\n", rm_index);
		}

		/* Every accept_dns_domain entry must
		 * itself be a valid LDH domain (no wildcards, no "."). */
		if (ikev2_accept_dns_domain(rmconf)) {
			const char *l = rc_vmem2str(
			    ikev2_accept_dns_domain(rmconf));
			char ent[256], nb[256];

			while (l && *l) {
				size_t el = 0;

				while (*l == ',' || *l == ' ' || *l == '\t')
					++l;
				while (l[el] && l[el] != ',' && l[el] != ' ' &&
				    l[el] != '\t')
					++el;
				if (el == 0)
					break;
				if (el >= sizeof(ent) ||
				    (memcpy(ent, l, el), ent[el] = '\0',
				     ikev2_dns_domain_normalize((uint8_t *)ent,
				     el, nb, sizeof(nb)) != 0)) {
					++*err;
					plog(PLOG_INTERR, PLOGLOC, 0,
					     "remote %s ikev2: accept_dns_domain entry "
					     "\"%.*s\" is not a valid domain name\n",
					     rm_index, (int)el, l);
				}
				l += el;
			}
		}

		IKEV2_CONF(kmp_auth_method, rmconf, kmp_auth_method, 0);
		if (!kmp_auth_method) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "remote %s ikev2 section lacks auth_method\n",
			     rm_index);
		}

		for (alg = kmp_auth_method; alg; alg = alg->next) {
			rc_vchar_t *pre_shared_key;
			rc_vchar_t *radius_server;
			rc_vchar_t *radius_secret_file;
			struct rc_pklist *peers_pubkey;

			switch (alg->algtype) {
			case RCT_ALG_PSK:
				IKEV2_CONF(pre_shared_key, rmconf,
					   pre_shared_key, 0);
				if (!pre_shared_key) {
					++*err;
					plog(PLOG_INTERR, PLOGLOC, 0,
					     "remote %s ikev2 section specifies auth_method psk, but pre_shared_key is not specified\n",
					     rm_index);
				} else {
					const char *path;
					int errcode;

					path = rc_vmem2str(pre_shared_key);
					if (!path) {
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "failed allocating memory\n");
						++*err;
						break;
					}

					errcode = rc_safefile(path, 1);
					switch (errcode) {
					case 0:
						break;
					case -1:
						++*err;
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "remote %s ikev2 section, failed accessing pre_shared_key file %s: %s\n",
						     rm_index, path, strerror(errno));
						break;
					default:
						++*err;
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "remote %s ikev2 section, pre_shared_key file %s is not safe, code %d: %s\n",
						     rm_index, path, errcode,
						     rc_safefile_strerror(errcode));
						break;
					}
				}
				break;
			case RCT_ALG_RSASIG:
			case RCT_ALG_DSS:
			case RCT_ALG_ECDSA:
			case RCT_ALG_EDDSA:
				IKEV2_CONF(peers_pubkey, rmconf, peers_pubkey,
				   0);
				/* When this signature method sits after an eap
				 * entry, it is the RESPONDER's own signing cert
				 * (RFC 7296 s2.16: the client authenticates via
				 * EAP, the responder via its certificate) - no
				 * peer public key is then needed, the client's
				 * AUTH is verified through the EAP MSK instead. */
				if (kmp_auth_method &&
				    kmp_auth_method->algtype == RCT_ALG_EAP)
					break;
				/* X.509-from-wire: cert_validate on means the
				 * peer's key comes from the certificate in the
				 * CERT payload (chain-validated against
				 * ca_file), so a config peers_public_key is not
				 * required — and must not be (it would let the
				 * caller pin a key even when chain validation
				 * is the intended trust model). */
				if (ikev2_cert_validate(rmconf) ==
				    RCT_BOOL_ON) {
					/* The trust anchor must be EXPLICIT: either
					 * ca_file (a pinned private CA) or
					 * cert_trust_system on (deliberate opt-in to
					 * the OS default CA store).  Neither is a
					 * config error: an implicit WebPKI trust
					 * would let any public-CA cert holder
					 * authenticate.  Both is also an error
					 * (ambiguous trust model). */
					if (ikev2_ca_file(rmconf) == NULL &&
					    ikev2_cert_trust_system(rmconf) !=
					    RCT_BOOL_ON) {
						++*err;
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "remote %s ikev2: cert_validate on requires ca_file, "
						     "or cert_trust_system on to trust the OS default CA store\n",
						     rm_index);
					} else if (ikev2_ca_file(rmconf) != NULL &&
					    ikev2_cert_trust_system(rmconf) ==
					    RCT_BOOL_ON) {
						++*err;
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "remote %s ikev2: ca_file and cert_trust_system on are "
						     "mutually exclusive\n", rm_index);
					} else if (ikev2_cert_trust_system(rmconf) ==
					    RCT_BOOL_ON)
						plog(PLOG_INTWARN, PLOGLOC, 0,
						     "remote %s ikev2: cert_trust_system on: peer chains "
						     "are validated against the OS default CA store\n",
						     rm_index);
					break;
				}
				if (!peers_pubkey) {
					++*err;
					plog(PLOG_INTERR, PLOGLOC, 0,
					     "remote %s ikev2 section specifies public key authentication, but peers_public_key is not specified\n",
					     rm_index);
				}
				break;
			case RCT_ALG_EAP:
				/* EAP remote-access auth (doc/eap-wiring-plan.md):
				 * selecting eap here is the configuration for
				 * iked to terminate the client's EAP by proxying
				 * it to a RADIUS server (relay engine is
				 * ikev2_eap_relay.c; the IKE_AUTH responder
				 * wiring lives in ikev2.c).  radius_server +
				 * secret file required; port defaults to 1812.
				 *
				 * RFC 7296 s2.16: EAP authenticates the initiator;
				 * the responder authenticates itself with its OWN
				 * method.  So eap MAY share the list with exactly
				 * ONE signature method (rsasig/ecdsa/dss): the
				 * responder signs its AUTH with that cert while
				 * proxying the client's EAP.  For an EAP-ONLY
				 * responder (RFC 5998, the mutual-EAP case) eap is
				 * the sole entry.  eap + psk is invalid: the
				 * responder cannot share a MSK and a pre-shared-key. */
				IKEV2_CONF(radius_server, rmconf,
					   radius_server, NULL);
				if (!radius_server) {
					++*err;
					plog(PLOG_INTERR, PLOGLOC, 0,
					     "remote %s ikev2 section specifies auth method eap, but radius_server is not specified\n",
					     rm_index);
				}
				IKEV2_CONF(radius_secret_file, rmconf,
					   radius_secret_file, NULL);
				if (!radius_secret_file) {
					++*err;
					plog(PLOG_INTERR, PLOGLOC, 0,
					     "remote %s ikev2 section specifies auth method eap, but radius_secret_file is not specified\n",
					     rm_index);
				}
				if (alg->next) {
					rc_type at = alg->next->algtype;
					if (at != RCT_ALG_RSASIG &&
					    at != RCT_ALG_ECDSA &&
					    at != RCT_ALG_DSS) {
						++*err;
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "remote %s ikev2 section: eap may be followed only by one signature method (rsasig/ecdsa/dss), got %s\n",
						     rm_index, rct2str(at));
					}
					if (alg->next->next) {
						++*err;
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "remote %s ikev2 section: eap may be followed by at most one signature method\n",
						     rm_index);
					}
				}
				break;
			default:
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section specifies unsupported kmp_auth_method (%s)\n",
				     rm_index, rct2str(alg->algtype));
				break;
			}
		}
	}
#define	UNSUPPORTED(x)	 do {						\
				if (kmp->x) {				\
					++*warn;			\
 					plog(PLOG_INTWARN, PLOGLOC, 0,	\
					     "remote %s ikev2 %s configuration field support is unimplemented, ignored\n", \
					     rm_index, #x);		\
				}					\
 			} while (0)

#define	IGNORED(x)	do {						\
				if (kmp->x) {				\
					++*warn;			\
					plog(PLOG_INTWARN, PLOGLOC, 0,	\
					     "remote %s ikev2 %s configuration field is ignored\n", \
					     rm_index, #x);		\
				}					\
			} while (0)

	UNSUPPORTED(verify_pubkey);
	UNSUPPORTED(send_cert);
	UNSUPPORTED(send_cert_req);
	UNSUPPORTED(support_proxy);
	UNSUPPORTED(proposal_check);
	UNSUPPORTED(kmp_sa_lifetime_byte);
	UNSUPPORTED(ipsec_sa_nego_time_limit);
	UNSUPPORTED(peers_kmp_port);
	IGNORED(dpd);
	IGNORED(dpd_retry);
	IGNORED(dpd_maxfails);

	/* The size of a Nonce MUST be between 16 and 256 octets inclusive. */
	if (kmp->nonce_size != 0
	    && (kmp->nonce_size < IKEV2_NONCE_SIZE_MIN ||
		kmp->nonce_size > IKEV2_NONCE_SIZE_MAX)) {
		++*err;
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "remote %s ikev2 nonce size (%d) is out of spec\n",
		     rm_index, kmp->nonce_size);
	}

	/*
	 * HERMES_IKE_PADDING_CONFIG Q1/Q6: max_padlen is in bytes and caps
	 * the SK padding (ikev2_encrypt); the Pad Length octet limits it to
	 * 255, larger values are clamped there.  A negative value silently
	 * disabled random_padlen (0 means "up to 255"), so refuse it.
	 */
	if (kmp->max_padlen < 0) {
		++*err;
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "remote %s ikev2 max_padlen (%d) must be 0..255 bytes\n",
		     rm_index, kmp->max_padlen);
	} else if (kmp->max_padlen > 255) {
		++*warn;
		plog(PLOG_INTWARN, PLOGLOC, 0,
		     "remote %s ikev2 max_padlen (%d) exceeds the 255-byte "
		     "Pad Length field; 255 is used\n",
		     rm_index, kmp->max_padlen);
	}

	/*
	 * HERMES_NONCE_CONFIG Q3: RFC 7296 s2.10 -- a nonce MUST be at
	 * least half the key size of the negotiated PRF.  Any PRF listed
	 * here may be the one negotiated, so warn (the config still loads;
	 * refusing it would be a behavior change) for each listed PRF the
	 * effective nonce size is too short for.
	 */
	{
		int nsz = kmp->nonce_size ? kmp->nonce_size
		    : IKEV2_DEFAULT_NONCE_SIZE;
		struct algdef *def;

		for (alg = kmp->kmp_prf_alg; alg; alg = alg->next) {
			for (def = &ikev2_transf_prf[0]; def->racoon_code != 0;
			    ++def) {
				if (def->racoon_code != alg->algtype)
					continue;
				if ((size_t)nsz * 2 < def->keylen) {
					++*warn;
					plog(PLOG_INTWARN, PLOGLOC, 0,
					     "remote %s ikev2 nonce size (%d) "
					     "is shorter than half the %s key "
					     "size (%zu); RFC 7296 s2.10 "
					     "requires at least %zu\n",
					     rm_index, nsz,
					     rct2str(alg->algtype),
					     def->keylen,
					     (def->keylen + 1) / 2);
				}
				break;
			}
		}
	}

	for (alg = kmp->kmp_enc_alg; alg; alg = alg->next) {
		struct encryptor_method *em;

		if (alg->algtype == RCT_ALG_IDEA3_CBC) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "remote %s ikev2 section, kmp_enc_alg %s unsupported: "
			     "ENCR_3IDEA has no specification (IANA lists no "
			     "reference; RFC 2451 does not define it)\n",
			     rm_index, rct2str(alg->algtype));
			continue;
		}
		em = ikev2_encr_method_of(alg->algtype, alg->keylen);
		if (em && !ENCRYPTOR_METHOD_AVAILABLE(em)) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "remote %s ikev2 section, kmp_enc_alg %s unsupported "
			     "by crypto library (%s: no %s cipher; OpenSSL legacy "
			     "provider missing or cipher not built)\n",
			     rm_index, rct2str(alg->algtype),
			     OpenSSL_version(OPENSSL_VERSION), em->name);
			continue;
		}
		if (!is_alg_supported(alg->algtype, alg->keylen, &ikev2_transf_encr[0])) {
			++*err;
			if (alg->keylen) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, kmp_enc_alg %s keylen %d unsupported\n",
				     rm_index, rct2str(alg->algtype),
				     alg->keylen);
			} else if (is_alg_variable_keylen(alg->algtype, &ikev2_transf_encr[0])) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, kmp_enc_alg %s need key length value\n",
				     rm_index, rct2str(alg->algtype));
			} else {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, kmp_enc_alg %s unsupported\n",
				     rm_index, rct2str(alg->algtype));
			}
		}
		if (alg->key) {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "remote %s ikev2 section, key string specified in kmp_enc_alg list, ignored\n",
			     rm_index);
		}
	}
	for (alg = kmp->kmp_prf_alg; alg; alg = alg->next) {
		if (!is_alg_supported(alg->algtype, alg->keylen, &ikev2_transf_prf[0])) {
			++*err;
			if (alg->keylen) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, kmp_prf_alg %s keylen %d unsupported\n",
				     rm_index, rct2str(alg->algtype),
				     alg->keylen);
			} else if (is_alg_variable_keylen(alg->algtype, &ikev2_transf_prf[0])) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, kmp_prf_alg %s need key length value\n",
				     rm_index, rct2str(alg->algtype));
			} else {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, kmp_prf_alg %s unsupported\n",
				     rm_index, rct2str(alg->algtype));
			}
		}
		if (alg->key) {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "remote %s ikev2 section, key string specified in kmp_prf_alg list, ignored\n",
			     rm_index);
		}
	}
	for (alg = kmp->kmp_hash_alg; alg; alg = alg->next) {
		if (alg->algtype == RCT_ALG_NON_AUTH)
			continue;
		if (!is_alg_supported(alg->algtype, alg->keylen, &ikev2_transf_integr[0])) {
			++*err;
			if (alg->keylen) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, unsupported kmp_hash_alg %s keylen %d\n",
				     rm_index, rct2str(alg->algtype),
				     alg->keylen);
			} else if (is_alg_variable_keylen(alg->algtype, &ikev2_transf_integr[0])) {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, kmp_hash_alg %s need key length value\n",
				     rm_index, rct2str(alg->algtype));
			} else {
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "remote %s ikev2 section, unsupported kmp_hash_alg %s\n",
				     rm_index, rct2str(alg->algtype));
			}
		}
		if (alg->key) {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "remote %s ikev2 section, key string specified for kmp_auth_alg list, ignored\n",
			     rm_index);
		}
	}
	for (alg = kmp->kmp_dh_group; alg; alg = alg->next) {
		if (!is_alg_supported(alg->algtype, 0, &ikev2_transf_dh[0])) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "remote %s ikev2 section, kmp_dh_group %s unsupported\n",
			     rm_index, rct2str(alg->algtype));
		}
		if (alg->keylen) {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "remote %s ikev2 section, key length specified for kmp_dh_group list, ignored\n",
			     rm_index);
		}
		if (alg->key) {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "remote %s ikev2 section, key string specified for kmp_dh_group list, ignored\n",
			     rm_index);
		}
	}

	ike_conf_check_deprecated_ikev2(rmconf, is_default_clause, rm_index,
					err, warn);

    done:
	free(rm_index);
}

/* check remote section of configuration */
static void
ike_conf_check_remote(struct rcf_remote *r, int *err, int *warn,
		      int is_default_clause)
{
#if !defined(IKEV1)
	if ((ike_acceptable_kmp(r) & RCF_ALLOW_IKEV1)
	    || r->ikev1) {
		++*err;
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "iked does not support IKEv1\n");
	}
#else
	ike_conf_check_ikev1(r, err, warn, is_default_clause);
#endif
	ike_conf_check_ikev2(r, err, warn, is_default_clause);
}

static void
ike_conf_check_policy(struct rcf_policy *policy, int *err, int *warn,
		      int is_default_clause)
{
	const char *pl_index;
	struct rc_addrlist *addr;

	if (is_default_clause)
		pl_index = "(default)";
	else
		pl_index = rc_vmem2str(policy->pl_index);

	if (policy->peers_sa_ipaddr) {
		addr = policy->peers_sa_ipaddr;
		switch (addr->type) {
		case RCT_ADDR_INET:
		case RCT_ADDR_MACRO:
			break;
		default:
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "unsupported type of address (%s) in peers_sa_ipaddr of policy %s\n",
			     rct2str(addr->type), pl_index);
			break;
		}
		if (addr->next) {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "multiple addresses in peers_sa_ipaddr of policy %s\n",
			     pl_index);
		}
	}

	if (policy->my_sa_ipaddr) {
		addr = policy->my_sa_ipaddr;
		switch (addr->type) {
		case RCT_ADDR_INET:
		case RCT_ADDR_MACRO:
			break;
		default:
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "unsupported type of address (%s) in my_sa_ipaddr of policy %s\n",
			     rct2str(addr->type), pl_index);
			break;
		}
		if (addr->next) {
			++*warn;
			plog(PLOG_INTWARN, PLOGLOC, 0,
			     "multiple addresses in my_sa_ipaddr of policy %s\n",
			     pl_index);
		}
	}
}

static void
ike_conf_check_sa(struct rcf_sa *sa, int *err, int *warn, int is_default_clause)
{
	struct rc_alglist *alg;
	const char *sa_index;

	if (!sa)
		return;

	if (is_default_clause)
		sa_index = "(default)";
	else
		sa_index = rc_vmem2str(sa->sa_index);

	/* check sa section */
	if (!is_default_clause) {
		rc_type sa_protocol;
		struct rc_alglist *enc_alg;
		struct rc_alglist *auth_alg;
		struct rc_alglist *comp_alg;

		SA_CONF(sa_protocol, sa, sa_protocol, 0);
		SA_CONF(enc_alg, sa, enc_alg, 0);
		SA_CONF(auth_alg, sa, auth_alg, 0);
		SA_CONF(comp_alg, sa, comp_alg, 0);

		switch (sa_protocol) {
#if 0
		case 0:
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "sa %s does not have sa_protocol field\n",
			     sa_index);
			break;
#endif
		case RCT_SATYPE_ESP:
			if (!enc_alg) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "sa %s is ESP but enc_alg is not specified\n",
				     sa_index);
			}
			if (!auth_alg) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "sa %s does not have auth_alg list\n",
				     sa_index);
			}
			if (sa->comp_alg) {
				++*warn;
				plog(PLOG_INTWARN, PLOGLOC, 0,
				     "sa %s specifies comp_alg, ignored\n",
				     sa_index);
			}
			break;
		case RCT_SATYPE_AH:
			if (sa->enc_alg) {
				++*warn;
				plog(PLOG_INTWARN, PLOGLOC, 0,
				     "sa %s specifies enc_alg, ignored\n",
				     sa_index);
			}
			if (!auth_alg) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "sa %s does not have auth_alg list\n",
				     sa_index);
			}
			if (sa->comp_alg) {
				++*warn;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "sa %s specifies comp_alg, ignored\n",
				     sa_index);
			}
			break;
		case RCT_SATYPE_IPCOMP:
			if (!comp_alg) {
				++*err;
				plog(PLOG_INTERR, PLOGLOC, 0,
				     "sa %s does not have comp_alg list\n",
				     sa_index);
			}
			if (sa->enc_alg) {
				++*warn;
				plog(PLOG_INTWARN, PLOGLOC, 0,
				     "sa %s specifies enc_alg, ignored\n",
				     sa_index);
			}
			if (sa->auth_alg) {
				++*warn;
				plog(PLOG_INTWARN, PLOGLOC, 0,
				     "sa %s specifies auth_alg, ignored\n",
				     sa_index);
			}
			break;
		default:
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "sa %s is unsupported protocol (type %s)\n",
			     sa_index, rct2str(sa->sa_protocol));
			break;
		}
	}
#ifdef DEBUG
	if (debug_pfkey)
		return;
#endif
	if (ike_conf_check_skip_kernel)
		return;		/* iked -C: no PF_KEY registration */

	for (alg = sa->enc_alg; alg; alg = alg->next) {
		if (!rcpfk_supported_enc(alg->algtype)) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "sa %s enc_alg %s not supported by kernel\n",
			     sa_index, rct2str(alg->algtype));
		}
	}
	for (alg = sa->auth_alg; alg; alg = alg->next) {
		if (!rcpfk_supported_auth(alg->algtype)) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "sa %s auth_alg %s not supported by kernel\n",
			     sa_index, rct2str(alg->algtype));
		}
	}
#ifdef notyet
	for (alg = sa->comp_alg; alg; alg = alg->next) {
		if (!rcpfk_supported_comp(alg->algtype)) {
			++*err;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "sa %s comp_alg %s not supported by kernel\n",
			     sa_index, rct2str(alg->algtype));
		}
	}
#endif
}

static void
ike_conf_check_ipsec(struct rcf_ipsec *ips, int *err, int *warn,
		     int is_default_clause)
{
	const char *ips_index;

	if (!ips)
		return;

	if (is_default_clause)
		ips_index = "(default)";
	else
		ips_index = rc_vmem2str(ips->ips_index);

	if (ips->ext_sequence == RCT_BOOL_ON) {
		/* ESN is implemented: the offer carries ESN_YES alongside
		 * ESN_NO, and a negotiated ESN_YES is lifted into the
		 * kernel SA (SADB_X_SAFLAGS_ESN / XFRM_STATE_ESN +
		 * XFRMA_REPLAY_ESN_VAL).  A kernel with no ESN support
		 * rejects the SA install at runtime, so no config warn. */
	}
}

static int
depr_policy_seen(struct rcf_policy **seen, int *n, struct rcf_policy *p)
{
	int i;

	for (i = 0; i < *n; ++i)
		if (seen[i] == p ||
		    (seen[i]->pl_index && p->pl_index &&
		     rc_vmemcmp(seen[i]->pl_index, p->pl_index) == 0))
			return 1;
	if (*n < 256)
		seen[(*n)++] = p;
	return 0;
}

/* check configuration */
int
ike_conf_check_consistency(void)
{
	int error = 0;
	int warn = 0;
	struct rcf_remote *r;
	struct rcf_selector **prevselp, *selector;
	struct rcf_policy *policy;
	struct rcf_ipsec *ipsec;
	struct rcf_policy *depr_seen[256];
	int depr_seen_n = 0;
	int depr_skip;

	TRACE((PLOGLOC, "checking configuration\n"));

	if (rcf_default_head) {
		if (rcf_default_head->remote)
			ike_conf_check_remote(rcf_default_head->remote, &error,
					      &warn, TRUE);
		if (rcf_default_head->policy)
			ike_conf_check_policy(rcf_default_head->policy, &error,
					      &warn, TRUE);
		if (rcf_default_head->ipsec)
			ike_conf_check_ipsec(rcf_default_head->ipsec, &error,
					     &warn, TRUE);
		if (rcf_default_head->sa)
			ike_conf_check_sa(rcf_default_head->sa, &error, &warn,
					  TRUE);
	}

	for (r = rcf_remote_head; r; r = r->next) {
		assert(r->rm_index);
		ike_conf_check_remote(r, &error, &warn, FALSE);
	}

	/* check selector section */
	for (prevselp = &rcf_selector_head;
	     (selector = *prevselp) != 0;
	     prevselp = *prevselp ? &(*prevselp)->next : prevselp) {
		rc_type action;

#ifdef notyet
		for each addr {
			if (type != RCT_ADDR_INET)
				unsupported;
		}
#endif

#ifdef notyet
		if (s->addrpool && ipsec_mode == transport) {
			++error;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "selector %s address pool is for tunnel mode only\n",
			     rc_vmem2str(selector->sl_index));
		}
#endif

		/* check policy section */
		policy = selector->pl;
		if (!policy) {
			++error;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "selector %s lacks policy_index\n",
			     rc_vmem2str(selector->sl_index));
			continue;
		}

		action = policy->action;
		if (!action)
			POLICY_DEFAULT(action, action, 0);
		switch (action) {
#if 0
		case 0:
			++error;
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "policy %s lacks action field\n",
			     rc_vmem2str(policy->pl_index));
			continue;
#endif
		case RCT_ACT_AUTO_IPSEC:
			break;
		default:
			TRACE((PLOGLOC, "skipping selector %s\n",
			       rc_vmem2str(selector->sl_index)));
			*prevselp = selector->next;
			rcf_free_selector(selector);
			continue;
		}
		/* policy->ipsec_level: iked does not care */

		ike_conf_check_policy(policy, &error, &warn, FALSE);

		/* deprecated-transform findings once per policy (the
		 * inbound and outbound selectors share it) */
		depr_skip = depr_policy_seen(depr_seen, &depr_seen_n, policy);

		/* check ipsec section */
		for (ipsec = policy->ips; ipsec; ipsec = ipsec->next) {
			ike_conf_check_ipsec(ipsec, &error, &warn, FALSE);
			ike_conf_check_sa(ipsec->sa_ah, &error, &warn, FALSE);
			ike_conf_check_sa(ipsec->sa_esp, &error, &warn, FALSE);
			ike_conf_check_sa(ipsec->sa_ipcomp, &error, &warn,
					  FALSE);
			if (!depr_skip) {
				struct rcf_remote *prm =
				    ike_conf_remote_of_policy(policy);
				uint acc = ike_acceptable_kmp(prm);

				/* once per protocol version the policy's
				 * remote can negotiate the SA with, under
				 * that version's clause switches */
				if (!acc || (acc & RCF_ALLOW_IKEV2)) {
					ike_conf_check_deprecated_sa(
					    ipsec->sa_ah, prm, 0, &error,
					    &warn);
					ike_conf_check_deprecated_sa(
					    ipsec->sa_esp, prm, 0, &error,
					    &warn);
				}
#ifdef IKEV1
				if (ikev1_remote_speaks_ikev1(prm)) {
					ike_conf_check_deprecated_sa(
					    ipsec->sa_ah, prm, 1, &error,
					    &warn);
					ike_conf_check_deprecated_sa(
					    ipsec->sa_esp, prm, 1, &error,
					    &warn);
				}
#endif
			}
		}
	}

	if (error > 0) {
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "configuration errors: %d, warnings: %d\n", error, warn);
		return -1;
	} else if (warn > 0) {
		plog(PLOG_INTWARN, PLOGLOC, 0,
		     "configuration errors: %d, warnings: %d\n", error, warn);
		return 0;
	}
	return 0;
}

struct sockaddr *
ike_determine_sa_endpoint(struct sockaddr_storage *ss,
			  struct rc_addrlist *config_ipaddr,
			  struct sockaddr *actual_addr)
{
	struct rc_addrlist *addrlist;
	struct sockaddr *addr;

	if (!config_ipaddr)
		return actual_addr;

	switch (config_ipaddr->type) {
	case RCT_ADDR_INET:
		memcpy(ss, config_ipaddr->a.ipaddr,
		       SOCKADDR_LEN(config_ipaddr->a.ipaddr));
		addr = (struct sockaddr *)ss;
		plog(PLOG_DEBUG, PLOGLOC, 0, "INET %s\n",
		    rcs_sa2str(actual_addr));
		if (!set_port(addr, extract_port(actual_addr))) {
			plog(PLOG_INTERR, PLOGLOC, 0, "set_port failed\n");
			return NULL;
		}
		break;

	case RCT_ADDR_MACRO:
		if (rcs_is_addr_wildcard(config_ipaddr))
			return actual_addr;

		if (rcs_getaddrlistbymacro(config_ipaddr->a.vstr,
					   &addrlist) != 0) {
			plog(PLOG_INTERR, PLOGLOC, 0,
			     "macro %.*s expansion failure\n",
			     (int)config_ipaddr->a.vstr->l,
			     config_ipaddr->a.vstr->s);
			return NULL;
		}
		plog(PLOG_DEBUG, PLOGLOC, 0, "MACRO %.*s %s\n",
		    (int)config_ipaddr->a.vstr->l,
		    config_ipaddr->a.vstr->s, rcs_sa2str(actual_addr));

		if (!rcs_matchaddr(addrlist, actual_addr)) {
		    plog(PLOG_INTERR, PLOGLOC, 0,
			    "rcs_matchaddr() failed\n");
			rcs_free_addrlist(addrlist);
			return NULL;
		}

		memcpy(ss, actual_addr, SA_LEN(actual_addr));
		rcs_free_addrlist(addrlist);
		addr = (struct sockaddr *)ss;
		if (!set_port(addr, extract_port(actual_addr))) {
			plog(PLOG_INTERR, PLOGLOC, 0, "set_port failed\n");
			return NULL;
		}
		break;

	default:
		plog(PLOG_INTERR, PLOGLOC, 0,
		     "my_sa_ipaddr or peers_sa_ipaddr is "
		     "unsupported address type (type %s)\n",
		     rct2str(config_ipaddr->type));
		return NULL;
	}

	return addr;
}

/*
 * Is the remote configured for EAP authentication?  This is the responder
 * trigger's guard for routing an IDi-without-AUTH message to the EAP relay:
 * only an eap remote is intercepted; everything else (PSK, signature, or an
 * unspecified method) keeps the plain reject.  RCT_ALG_EAP is chosen in
 * ike_conf_check_ikev2() and requires radius_server + radius_secret_file.
 */
int
ikev2_eap_remote(struct ikev2_sa *sa)
{
	struct rc_alglist *alg;

	if (!sa || !sa->rmconf)
		return 0;
	alg = ikev2_kmp_auth_method(sa->rmconf);
	if (!alg)
		return 0;	/* unspecified: not EAP, stay on the reject path */
	/* EAP anywhere in the method list marks this an EAP remote: the
	 * client authenticates via EAP (RFC 7296 s2.16) even when the
	 * responder additionally signs with its own cert. */
	for (; alg; alg = alg->next)
		if (alg->algtype == RCT_ALG_EAP)
			return 1;
	return 0;
}

/*
 * The responder's OWN auth method for an EAP remote (RFC 7296 s2.16):
 * EAP authenticates the initiator, the responder signs with its own
 * signature method - the first non-EAP method in kmp_auth_method.  For an
 * EAP-ONLY responder (RFC 5998) there is none, returning 0 (the caller
 * derives the responder AUTH from the shared MSK instead).
 */
int
ikev2_eap_responder_method(struct ikev2_sa *sa)
{
	struct rc_alglist *alg;

	if (!sa || !sa->rmconf)
		return 0;
	for (alg = ikev2_kmp_auth_method(sa->rmconf); alg; alg = alg->next) {
		if (alg->algtype == RCT_ALG_EAP)
			continue;
		/* only a signature method is valid beside eap (checked in
		 * ike_conf_check_ikev2); map it to an IKEv2 AUTH method.
		 * Delegate to the SAME mapper as ikev2_auth_method() so the
		 * EAP responder path cannot drift: method 14 (RFC 7427 DS, eg
		 * RSASSA-PSS or ecdsa-with-SHA2, strongest hash) when
		 * SIG_HASH_ALGORITHMS was exchanged, else method 1 / 9/10/11,
		 * AND the allow_nsa_deprecated / allow_rfc_deprecated closure
		 * (via ikev2_auth_depr_refused inside) applies identically. */
		return ikev2_auth_method_for_alg(sa, alg);
	}
	return 0;
}

/* does any remote (or the default) set mobike_initiate on? */
int
ike_conf_any_mobike_initiate(void)
{
	struct rcf_remote *r;

	for (r = rcf_remote_head; r; r = r->next)
		if (ikev2_mobike_initiate(r) == RCT_BOOL_ON)
			return 1;
	return 0;
}
