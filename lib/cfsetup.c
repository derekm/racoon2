/* $Id: cfsetup.c,v 1.103 2008/11/13 05:59:53 fukumoto Exp $ */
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

#include <netinet/in.h>		/* for checking selectors */

#include <stdlib.h>
#include <netdb.h>		/* EAI_NONAME */
#include <string.h>
#include <stddef.h>
#include <limits.h>
#include <inttypes.h>
#include <stdio.h>
#include <errno.h>

#include "racoon.h"
#include "cfsetup.h"
#include "safefile.h"

#ifndef SIZE_T_MAX
#define SIZE_T_MAX ((size_t)~0ull)
#endif

#define RCF_CALL_TDF(cl, dd) \
do { \
	int (*func) (struct cf_list *, void *); \
	if (rcf_check_cft((cl), CFT_DIRECTIVE)) \
		goto err; \
	if ((func = rcf_get_tdf((cl)->d.dir)) == 0) { \
		plog(PLOG_INTERR, PLOGLOC, NULL, \
		    "no function for %d at %d in %s\n", \
			(cl)->d.dir, (cl)->lineno, (cl)->file); \
		goto err; \
	} \
	if ((*func)((cl), (dd))) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_VDUP(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rc_vdup(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_KMP(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_kmp(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_PKLIST(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_pklist(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_ADDRLIST(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_addrlist(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_IDLIST(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_idlist(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_ALGLIST(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_alglist(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_POLICY(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_policy(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_IPSEC(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_ipsec(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_SA(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_sa(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

#define DEEPCOPY_LOG(src, dst) \
do { \
	if ((src) != 0 && ((dst) = rcf_deepcopy_log(src)) == 0) \
		goto err; \
} while (/*CONSTCOND*/0)

extern struct cf_lists *cf_lists;

struct rcf_setval *rcf_setval_head = 0;
struct rcf_default *rcf_default_head = 0;
struct rcf_interface *rcf_interface_head = 0;
struct rcf_resolver *rcf_resolver_head = 0;
struct rcf_remote *rcf_remote_head = 0;
struct rcf_selector *rcf_selector_head = 0;
struct rcf_addresspool *rcf_addresspool_head = 0;

static int (*rcf_get_tdf (rcf_tdir))(struct cf_list *, void *);
	/* setval */
static int rcf_fix_setval (struct rcf_setval **);
static void rcf_clean_setval_list (struct rcf_setval *);
static void rcf_clean_setval (struct rcf_setval *);
	/* interface */
static int rcf_fix_interface (struct rcf_interface **);
static void rcf_clean_interface_list (struct rcf_interface *);
static int rcf_fix_if_ike (struct cf_list *, void *);
static int rcf_fix_if_kink (struct cf_list *, void *);
static int rcf_fix_if_spmd (struct cf_list *, void *);
static int rcf_fix_if_spmd_passwd (struct cf_list *, void *);
static int rcf_fix_if_bypass (struct cf_list *, void *);
	/* resolver */
static int rcf_fix_resolver (struct rcf_resolver **);
static void rcf_clean_resolver_list (struct rcf_resolver *);
static int rcf_fix_nameserver (struct cf_list *, void *);
static int rcf_fix_dns_query (struct cf_list *, void *);
static int rcf_fix_resolver_enable (struct cf_list *, void *);
	/* remote */
static int rcf_fix_remote (struct rcf_remote **);
static void rcf_clean_remote_list (struct rcf_remote *);
static void rcf_clean_remote (struct rcf_remote *);
struct rcf_remote *rcf_deepcopy_remote (struct rcf_remote *);
static int rcf_fix_acceptable_kmp (struct cf_list *, void *);
static int rcf_fix_ikev1 (struct cf_list *, void *);
static int rcf_fix_ikev2 (struct cf_list *, void *);
static int rcf_fix_kink (struct cf_list *, void *);
static int rcf_fix_selector_index (struct cf_list *, void *);
static int rcf_fix_logmode (struct cf_list *, void *);
static int rcf_fix_passive (struct cf_list *, void *);
static int rcf_fix_use_coa (struct cf_list *, void *);
static int rcf_fix_logfile (struct cf_list *, void *);
static int rcf_fix_peers_ipaddr (struct cf_list *, void *);
static int rcf_fix_peers_kmp_port (struct cf_list *, void *);
static int rcf_fix_verify_id (struct cf_list *, void *);
static int rcf_fix_verify_pubkey (struct cf_list *, void *);
static int rcf_fix_send_cert (struct cf_list *, void *);
static int rcf_fix_send_cert_req (struct cf_list *, void *);
static int rcf_fix_nonce_size (struct cf_list *, void *);
static int rcf_fix_initial_contact (struct cf_list *, void *);
static int rcf_fix_support_proxy (struct cf_list *, void *);
static int rcf_fix_my_id (struct cf_list *, void *);
static int rcf_fix_peers_id (struct cf_list *, void *);
static int rcf_fix_selector_check (struct cf_list *, void *);
static int rcf_fix_proposal_check (struct cf_list *, void *);
static int rcf_fix_random_pad_content (struct cf_list *, void *);
static int rcf_fix_random_padlen (struct cf_list *, void *);
static int rcf_fix_max_padlen (struct cf_list *, void *);
static int rcf_fix_max_retry_to_send (struct cf_list *, void *);
static int rcf_fix_interval_to_send (struct cf_list *, void *);
static int rcf_fix_times_per_send (struct cf_list *, void *);
static int rcf_fix_kmp_sa_lifetime_time (struct cf_list *, void *);
static int rcf_fix_kmp_sa_lifetime_byte (struct cf_list *, void *);
static int rcf_fix_kmp_sa_nego_time_limit (struct cf_list *, void *);
static int rcf_fix_kmp_sa_grace_period (struct cf_list *, void *);
static int rcf_fix_ipsec_sa_nego_time_limit (struct cf_list *, void *);
static int rcf_fix_kmp_enc_alg (struct cf_list *, void *);
static int rcf_fix_kmp_hash_alg (struct cf_list *, void *);
static int rcf_fix_kmp_prf_alg (struct cf_list *, void *);
static int rcf_fix_kmp_auth_method (struct cf_list *, void *);
static int rcf_fix_kmp_dh_group (struct cf_list *, void *);
static int rcf_fix_exchange_mode (struct cf_list *, void *);
static int rcf_fix_my_gssapi_id (struct cf_list *, void *);
static int rcf_fix_cookie_required (struct cf_list *, void *);
static int rcf_fix_addke_required (struct cf_list *, void *);
static int rcf_fix_addke_alg (struct cf_list *, void *);
static int rcf_fix_parent_child_strength (struct cf_list *, void *);
static int rcf_fix_addke_unrequested (struct cf_list *, void *);
static int rcf_fix_allow_nsa_deprecated (struct cf_list *, void *);
static int rcf_fix_allow_rfc_deprecated (struct cf_list *, void *);
static int rcf_fix_offer_intermediate (struct cf_list *, void *);
static int rcf_fix_offer_sig_hash_algorithms (struct cf_list *, void *);
static int rcf_fix_sig_hash_rsa_pss (struct cf_list *, void *);
static int rcf_fix_require_config (struct cf_list *, void *);
static int rcf_fix_use_ppk (struct cf_list *, void *);
static int rcf_fix_ppk_mandatory (struct cf_list *, void *);
static int rcf_fix_childless (struct cf_list *, void *);
static int rcf_fix_natt_follow_mapping (struct cf_list *, void *);
static int rcf_fix_tcp_encap (struct cf_list *, void *);
static int rcf_fix_esp_tcp_encap (struct cf_list *, void *);
static int rcf_fix_ppk_id (struct cf_list *, void *);
static int rcf_fix_session_resumption (struct cf_list *, void *);
static int rcf_fix_session_resume_key (struct cf_list *, void *);
static int rcf_fix_session_resume_lifetime (struct cf_list *, void *);
static int rcf_fix_send_peers_id (struct cf_list *, void *);
static int rcf_fix_nat_traversal (struct cf_list *, void *);
static int rcf_fix_natd_public_address (struct cf_list *, void *);
static int rcf_fix_my_principal (struct cf_list *, void *);
static int rcf_fix_peers_principal (struct cf_list *, void *);
static int rcf_fix_need_pfs (struct cf_list *, void *);
static int rcf_fix_my_public_key (struct cf_list *, void *);
static int rcf_fix_peers_public_key (struct cf_list *, void *);
static int rcf_fix_pre_shared_key (struct cf_list *, void *);
static int rcf_fix_redirect_to (struct cf_list *, void *);
static int rcf_fix_cert_validate (struct cf_list *, void *);
static int rcf_fix_ca_file (struct cf_list *, void *);
static int rcf_fix_legacy_split_netmask (struct cf_list *, void *);
static int rcf_fix_multiple_auth (struct cf_list *, void *);
static int rcf_fix_auth_lifetime (struct cf_list *, void *);
static int rcf_fix_honor_auth_lifetime (struct cf_list *, void *);
static int rcf_fix_ikeauth_child_dh (struct cf_list *, void *);
static int rcf_fix_mobike_initiate (struct cf_list *, void *);
static int rcf_fix_multi_auth_second_id (struct cf_list *, void *);
static int rcf_fix_nbns (struct cf_list *, void *);
static int rcf_fix_cert_intermediates (struct cf_list *, void *);
static int rcf_fix_accept_dns_domain (struct cf_list *, void *);
static int rcf_fix_redirect_period (struct cf_list *, void *);
static int rcf_fix_redirect_max (struct cf_list *, void *);
static int rcf_fix_accept_redirect (struct cf_list *, void *);
static int rcf_fix_cert_cn_fallback (struct cf_list *, void *);
static int rcf_fix_allow_wildcard_cert (struct cf_list *, void *);
static int rcf_fix_cert_trust_system (struct cf_list *, void *);
static int rcf_fix_radius_server (struct cf_list *, void *);
static int rcf_fix_radius_port (struct cf_list *, void *);
static int rcf_fix_radius_secret_file (struct cf_list *, void *);
static int rcf_fix_dpd (struct cf_list *, void *);
static int rcf_fix_dpd_delay (struct cf_list *, void *);
static int rcf_fix_dpd_retry (struct cf_list *, void *);
static int rcf_fix_dpd_maxfail (struct cf_list *, void *);
static int rcf_fix_mobility_role (struct cf_list *, void *);
static int rcf_fix_script (struct cf_list *, void *);
static int rcf_fix_use_addresspool (struct cf_list *, void *);
static int rcf_fix_request (struct cf_list *, void *);
static int rcf_fix_dns (struct cf_list *, void *);
static int rcf_fix_dhcp (struct cf_list *, void *);
static int rcf_fix_application_version (struct cf_list *, void *);
static int rcf_fix_dns_domain (struct cf_list *, void *);
static int rcf_fix_dnssec_ta (struct cf_list *, void *);
static int rcf_fix_mip6_home_prefix (struct cf_list *, void *);
	/* selector */
static int rcf_fix_selector (struct rcf_selector **);
static void rcf_clean_selector_list (struct rcf_selector *head);
static void rcf_clean_selector (struct rcf_selector *sl);
static struct rcf_selector *rcf_deepcopy_selector (struct rcf_selector *);
static int rcf_fix_selector_order (struct cf_list *, void *);
static int rcf_fix_direction (struct cf_list *, void *);
static int rcf_fix_srcaddr (struct cf_list *, void *);
static int rcf_fix_dstaddr (struct cf_list *, void *);
static int rcf_fix_upper_layer_protocol (struct cf_list *, void *);
static int rcf_fix_next_header_including (struct cf_list *, void *);
static int rcf_setproto (rc_vchar_t *, int *);
static int rcf_fix_tagged (struct cf_list *, void *);
static int rcf_fix_policy_index (struct cf_list *, void *);
static int rcf_fix_reqid (struct cf_list *, void *);
	/* policy */
static int rcf_fix_policy (rc_vchar_t *pl_index, struct rcf_policy **);
static void rcf_clean_policy (struct rcf_policy *pl);
static struct rcf_policy *rcf_deepcopy_policy (struct rcf_policy *);
static int rcf_fix_action (struct cf_list *, void *);
static int rcf_fix_install (struct cf_list *, void *);
static int rcf_fix_remote_index (struct cf_list *, void *);
static int rcf_fix_ipsec_index (struct cf_list *, void *);
static int rcf_fix_ipsec_mode (struct cf_list *, void *);
static int rcf_fix_my_sa_ipaddr (struct cf_list *, void *);
static int rcf_fix_peers_sa_ipaddr (struct cf_list *, void *);
static int rcf_fix_ipsec_level (struct cf_list *, void *);
static int rcf_fix_initial_child_ke (struct cf_list *, void *);
	/* ipsec */
static int rcf_fix_ipsec (rc_vchar_t *ips_index, struct rcf_ipsec **);
static void rcf_clean_ipsec_list (struct rcf_ipsec *head);
static void rcf_clean_ipsec (struct rcf_ipsec *head);
static struct rcf_ipsec *rcf_deepcopy_ipsec (struct rcf_ipsec *);
static int rcf_fix_ipsec_sa_lifetime_time (struct cf_list *, void *);
static int rcf_fix_ipsec_sa_lifetime_byte (struct cf_list *, void *);
static int rcf_fix_ext_sequence (struct cf_list *, void *);
static int rcf_fix_sa_index (struct cf_list *, void *);
	/* sa */
static int rcf_fix_sa (rc_vchar_t *sa_index, struct rcf_sa **);
static void rcf_clean_sa (struct rcf_sa *sa);
static struct rcf_sa *rcf_deepcopy_sa (struct rcf_sa *);
static int rcf_fix_sa_protocol (struct cf_list *, void *);
static int rcf_fix_esp_enc_alg (struct cf_list *, void *);
static int rcf_fix_esp_auth_alg (struct cf_list *, void *);
static int rcf_fix_esp_addke_alg (struct cf_list *, void *);
static int rcf_fix_ah_auth_alg (struct cf_list *, void *);
static int rcf_fix_ah_addke_alg (struct cf_list *, void *);
static int rcf_fix_ipcomp_alg (struct cf_list *, void *);
static int rcf_fix_spi (struct cf_list *, void *);
static int rcf_fix_mark (struct cf_list *, void *);
static int rcf_fix_mark_value (struct cf_list *, void *);
static int rcf_fix_mark_mask (struct cf_list *, void *);
static int rcf_fix_if_id (struct cf_list *, void *);
static int rcf_fix_offload (struct cf_list *, void *);
static int rcf_fix_offload_dev (struct cf_list *, void *);
static int rcf_fix_offload_dir (struct cf_list *, void *);
	/* default */
static int rcf_fix_default (struct rcf_default **);
static void rcf_clean_default_list (struct rcf_default *);
	/* addresspool */
static int rcf_fix_addresspool(struct rcf_addresspool **);
static void rcf_clean_addresspool_list(struct rcf_addresspool *);

	/* list parsing */
static void rcf_clean_kmp (struct rcf_kmp *);
static struct rcf_kmp *rcf_deepcopy_kmp (struct rcf_kmp *);
static void rcf_clean_log (struct rc_log *);
static struct rc_log *rcf_deepcopy_log (struct rc_log *);
static int rcf_fix_addrlist (struct cf_list *, struct rc_addrlist **, int, int);
static void rcf_clean_addrlist (struct rc_addrlist *);
static struct rc_addrlist *rcf_deepcopy_addrlist (struct rc_addrlist *);
static int rcf_fix_idlist (struct cf_list *, struct rc_idlist **);
static void rcf_clean_idlist (struct rc_idlist *);
static struct rc_idlist *rcf_deepcopy_idlist (struct rc_idlist *);
static int rcf_fix_alglist (struct cf_list *, struct rc_alglist **);
static void rcf_clean_alglist (struct rc_alglist *);
static struct rc_alglist *rcf_deepcopy_alglist (struct rc_alglist *);
static int rcf_fix_pklist (struct cf_list *, struct rc_pklist **, int);
static void rcf_clean_pklist (struct rc_pklist *);
static struct rc_pklist *rcf_deepcopy_pklist (struct rc_pklist *);
static int rcf_fix_string (struct cf_list *, rc_vchar_t **);
static int rcf_fix_string_replace (struct cf_list *, rc_vchar_t **);
static int rcf_fix_value (struct cf_list *, rc_type *);
static int rcf_fix_boolean (struct cf_list *, rc_type *);
static int rcf_fix_number (struct cf_list *, int *);
static int rcf_check_cfd (struct cf_list *, rcf_tdir);
static int rcf_check_cft (struct cf_list *, rcf_t);
static struct cf_list *rcf_get_cf_policy (rc_vchar_t *);
static struct cf_list *rcf_get_cf_ipsec (rc_vchar_t *);
static struct cf_list *rcf_get_cf_sa (rc_vchar_t *);

struct rcf_tdf_t {
	rcf_tdir type;
	int (*tdf) (struct cf_list *, void *);
} rcf_tdf[] = {
	/* interface */
	{ CFD_IF_IKE,			rcf_fix_if_ike, },
	{ CFD_IF_KINK,			rcf_fix_if_kink, },
	{ CFD_IF_SPMD,			rcf_fix_if_spmd, },
	{ CFD_IF_BYPASS,		rcf_fix_if_bypass, },
	/* spmd IF password file */
	{ CFD_IF_SPMD_PASSWD,		rcf_fix_if_spmd_passwd, },
	/* resolver */
	{ CFD_NAMESERVER,		rcf_fix_nameserver, },
	{ CFD_DNS_QUERY,		rcf_fix_dns_query, },
	{ CFD_RESOLVER,			rcf_fix_resolver_enable, },
	/* remote */
	{ CFD_IKEV1,			rcf_fix_ikev1, },
	{ CFD_IKEV2,			rcf_fix_ikev2, },
	{ CFD_KINK,			rcf_fix_kink, },
	{ CFD_ACCEPTABLE_KMP,		rcf_fix_acceptable_kmp, },
	{ CFD_SELECTOR_INDEX,		rcf_fix_selector_index, },
	{ CFD_LOGMODE,			rcf_fix_logmode, },
	{ CFD_LOGFILE,			rcf_fix_logfile, },
	{ CFD_PASSIVE,			rcf_fix_passive, },
	{ CFD_USE_COA,			rcf_fix_use_coa, },
	{ CFD_PEERS_IPADDR,		rcf_fix_peers_ipaddr, },
	{ CFD_PEERS_KMP_PORT,		rcf_fix_peers_kmp_port, },
	{ CFD_VERIFY_ID,		rcf_fix_verify_id, },
	{ CFD_CERT_VALIDATE,		rcf_fix_cert_validate, },
	{ CFD_CA_FILE,			rcf_fix_ca_file, },
	{ CFD_LEGACY_SPLIT_NETMASK,		rcf_fix_legacy_split_netmask, },
	{ CFD_MULTIPLE_AUTH,		rcf_fix_multiple_auth, },
	{ CFD_AUTH_LIFETIME,		rcf_fix_auth_lifetime, },
	{ CFD_HONOR_AUTH_LIFETIME,	rcf_fix_honor_auth_lifetime, },
	{ CFD_IKEAUTH_CHILD_DH,		rcf_fix_ikeauth_child_dh, },
	{ CFD_MOBIKE_INITIATE,		rcf_fix_mobike_initiate, },
	{ CFD_MULTI_AUTH_SECOND_ID,	rcf_fix_multi_auth_second_id, },
	{ CFD_CERT_INTERMEDIATES,		rcf_fix_cert_intermediates, },
	{ CFD_ACCEPT_DNS_DOMAIN,		rcf_fix_accept_dns_domain, },
	{ CFD_REDIRECT_PERIOD,		rcf_fix_redirect_period, },
	{ CFD_REDIRECT_MAX,		rcf_fix_redirect_max, },
	{ CFD_ACCEPT_REDIRECT,		rcf_fix_accept_redirect, },
	{ CFD_CERT_CN_FALLBACK,		rcf_fix_cert_cn_fallback, },
	{ CFD_ALLOW_WILDCARD_CERT,		rcf_fix_allow_wildcard_cert, },
	{ CFD_CERT_TRUST_SYSTEM,		rcf_fix_cert_trust_system, },
	{ CFD_VERIFY_PUBKEY,		rcf_fix_verify_pubkey, },
	{ CFD_SEND_CERT,		rcf_fix_send_cert, },
	{ CFD_SEND_CERT_REQ,		rcf_fix_send_cert_req, },
	{ CFD_NONCE_SIZE,		rcf_fix_nonce_size, },
	{ CFD_INITIAL_CONTACT,		rcf_fix_initial_contact, },
	{ CFD_SUPPORT_PROXY,		rcf_fix_support_proxy, },
	{ CFD_MY_ID,			rcf_fix_my_id, },
	{ CFD_PEERS_ID,			rcf_fix_peers_id, },
	{ CFD_SELECTOR_CHECK,		rcf_fix_selector_check, },
	{ CFD_PROPOSAL_CHECK,		rcf_fix_proposal_check, },
	{ CFD_RANDOM_PAD_CONTENT,	rcf_fix_random_pad_content, },
	{ CFD_RANDOM_PADLEN,		rcf_fix_random_padlen, },
	{ CFD_MAX_PADLEN,		rcf_fix_max_padlen, },
	{ CFD_MAX_RETRY_TO_SEND,	rcf_fix_max_retry_to_send, },
	{ CFD_INTERVAL_TO_SEND,		rcf_fix_interval_to_send, },
	{ CFD_TIMES_PER_SEND,		rcf_fix_times_per_send, },
	{ CFD_KMP_SA_LIFETIME_TIME,	rcf_fix_kmp_sa_lifetime_time, },
	{ CFD_KMP_SA_LIFETIME_BYTE,	rcf_fix_kmp_sa_lifetime_byte, },
	{ CFD_KMP_SA_NEGO_TIME_LIMIT,	rcf_fix_kmp_sa_nego_time_limit, },
	{ CFD_KMP_SA_GRACE_PERIOD,	rcf_fix_kmp_sa_grace_period, },
	{ CFD_IPSEC_SA_NEGO_TIME_LIMIT,	rcf_fix_ipsec_sa_nego_time_limit, },
	{ CFD_KMP_ENC_ALG,		rcf_fix_kmp_enc_alg, },
	{ CFD_KMP_HASH_ALG,		rcf_fix_kmp_hash_alg, },
	{ CFD_KMP_PRF_ALG,		rcf_fix_kmp_prf_alg, },
	{ CFD_KMP_AUTH_METHOD,		rcf_fix_kmp_auth_method, },
	{ CFD_KMP_DH_GROUP,		rcf_fix_kmp_dh_group, },
	{ CFD_EXCHANGE_MODE,		rcf_fix_exchange_mode, },
	{ CFD_MY_GSSAPI_ID,		rcf_fix_my_gssapi_id, },
	{ CFD_COOKIE_REQUIRED,		rcf_fix_cookie_required, },
	{ CFD_ADDKE_REQUIRED,		rcf_fix_addke_required, },
	{ CFD_ADDKE_ALG,		rcf_fix_addke_alg, },
	{ CFD_PARENT_CHILD_STRENGTH,	rcf_fix_parent_child_strength, },
	{ CFD_ADDKE_UNREQUESTED,	rcf_fix_addke_unrequested, },
	{ CFD_ALLOW_NSA_DEPRECATED,	rcf_fix_allow_nsa_deprecated, },
	{ CFD_ALLOW_RFC_DEPRECATED,	rcf_fix_allow_rfc_deprecated, },
	{ CFD_OFFER_INTERMEDIATE,	rcf_fix_offer_intermediate, },
	{ CFD_OFFER_SIG_HASH_ALGORITHMS, rcf_fix_offer_sig_hash_algorithms, },
	{ CFD_SIG_HASH_RSA_PSS, rcf_fix_sig_hash_rsa_pss, },
	{ CFD_USE_PPK,			rcf_fix_use_ppk, },
	{ CFD_CHILDLESS,			rcf_fix_childless, },
	{ CFD_NATT_FOLLOW_MAPPING,		rcf_fix_natt_follow_mapping, },
	{ CFD_TCP_ENCAP,			rcf_fix_tcp_encap, },
	{ CFD_ESP_TCP_ENCAP,			rcf_fix_esp_tcp_encap, },
	{ CFD_REQUIRE_CONFIG,		rcf_fix_require_config, },
	{ CFD_PPK_MANDATORY,		rcf_fix_ppk_mandatory, },
	{ CFD_PPK_ID,			rcf_fix_ppk_id, },
	{ CFD_SEND_PEERS_ID,		rcf_fix_send_peers_id, },
	{ CFD_NAT_TRAVERSAL,		rcf_fix_nat_traversal, },
	{ CFD_NATD_PUBLIC_ADDRESS,	rcf_fix_natd_public_address, },
	{ CFD_MY_PRINCIPAL,		rcf_fix_my_principal, },
	{ CFD_PEERS_PRINCIPAL,		rcf_fix_peers_principal, },
	{ CFD_NEED_PFS,			rcf_fix_need_pfs, },
	{ CFD_MY_PUBLIC_KEY,		rcf_fix_my_public_key, },
	{ CFD_PEERS_PUBLIC_KEY,		rcf_fix_peers_public_key, },
	{ CFD_PRE_SHARED_KEY,		rcf_fix_pre_shared_key, },
	{ CFD_REDIRECT_TO,		rcf_fix_redirect_to, },
	{ CFD_RADIUS_SERVER,		rcf_fix_radius_server, },
	{ CFD_RADIUS_PORT,		rcf_fix_radius_port, },
	{ CFD_RADIUS_SECRET_FILE,	rcf_fix_radius_secret_file, },
	{ CFD_USE_SESSION_RESUMPTION,	rcf_fix_session_resumption, },
	{ CFD_SESSION_RESUME_TICKET_KEY, rcf_fix_session_resume_key, },
	{ CFD_SESSION_RESUME_TICKET_LIFETIME, rcf_fix_session_resume_lifetime, },
	{ CFD_DPD,			rcf_fix_dpd, },
	{ CFD_DPD_DELAY,		rcf_fix_dpd_delay, },
	{ CFD_DPD_RETRY,		rcf_fix_dpd_retry, },
	{ CFD_DPD_MAXFAIL,		rcf_fix_dpd_maxfail, },
	{ CFD_MOBILITY_ROLE,		rcf_fix_mobility_role, },
	{ CFD_SCRIPT,			rcf_fix_script, },
	{ CFD_ADDRESSPOOL,		rcf_fix_use_addresspool },
	{ CFD_REQUEST,			rcf_fix_request },
	{ CFD_DNS,			rcf_fix_dns },
	{ CFD_DHCP,			rcf_fix_dhcp },
	{ CFD_NBNS,			rcf_fix_nbns },
	{ CFD_APPLICATION_VERSION,	rcf_fix_application_version },
	{ CFD_DNS_DOMAIN,		rcf_fix_dns_domain },
	{ CFD_DNSSEC_TA,		rcf_fix_dnssec_ta },
	{ CFD_MIP6_HOME_PREFIX,		rcf_fix_mip6_home_prefix },
	/* selector */
	{ CFD_SELECTOR_ORDER,		rcf_fix_selector_order, },
	{ CFD_DIRECTION,		rcf_fix_direction, },
	{ CFD_SRCADDR,			rcf_fix_srcaddr, },
	{ CFD_DSTADDR,			rcf_fix_dstaddr, },
	{ CFD_UPPER_LAYER_PROTOCOL,	rcf_fix_upper_layer_protocol, },
	{ CFD_NEXT_HEADER_INCLUDING,	rcf_fix_next_header_including, },
	{ CFD_TAGGED,			rcf_fix_tagged, },
	{ CFD_POLICY_INDEX,		rcf_fix_policy_index, },
	{ CFD_REQID,			rcf_fix_reqid, },
	/* policy */
	{ CFD_ACTION,			rcf_fix_action, },
	{ CFD_INSTALL,			rcf_fix_install, },
	{ CFD_REMOTE_INDEX,		rcf_fix_remote_index, },
	{ CFD_IPSEC_INDEX,		rcf_fix_ipsec_index, },
	{ CFD_IPSEC_MODE,		rcf_fix_ipsec_mode, },
	{ CFD_MY_SA_IPADDR,		rcf_fix_my_sa_ipaddr, },
	{ CFD_PEERS_SA_IPADDR,		rcf_fix_peers_sa_ipaddr, },
	{ CFD_IPSEC_LEVEL,		rcf_fix_ipsec_level, },
	{ CFD_INITIAL_CHILD_KE,		rcf_fix_initial_child_ke, },
	/* ipsec */
	{ CFD_IPSEC_SA_LIFETIME_TIME,	rcf_fix_ipsec_sa_lifetime_time, },
	{ CFD_IPSEC_SA_LIFETIME_BYTE,	rcf_fix_ipsec_sa_lifetime_byte, },
	{ CFD_EXT_SEQUENCE,		rcf_fix_ext_sequence, },
	{ CFD_SA_INDEX,			rcf_fix_sa_index, },
	/* sa */
	{ CFD_SA_PROTOCOL,		rcf_fix_sa_protocol, },
	{ CFD_ESP_ENC_ALG,		rcf_fix_esp_enc_alg, },
	{ CFD_ESP_AUTH_ALG,		rcf_fix_esp_auth_alg, },
	{ CFD_ESP_ADDKE_ALG,		rcf_fix_esp_addke_alg, },
	{ CFD_AH_AUTH_ALG,		rcf_fix_ah_auth_alg, },
	{ CFD_AH_ADDKE_ALG,		rcf_fix_ah_addke_alg, },
	{ CFD_IPCOMP_ALG,		rcf_fix_ipcomp_alg, },
	{ CFD_SPI,			rcf_fix_spi, },
	{ CFD_MARK,			rcf_fix_mark, },
	{ CFD_MARK_VALUE,		rcf_fix_mark_value, },
	{ CFD_MARK_MASK,		rcf_fix_mark_mask, },
	{ CFD_IF_ID,			rcf_fix_if_id, },
	{ CFD_OFFLOAD,			rcf_fix_offload, },
	{ CFD_OFFLOAD_DEV,		rcf_fix_offload_dev, },
	{ CFD_OFFLOAD_DIR,		rcf_fix_offload_dir, },
};

static int (*rcf_get_tdf(rcf_tdir dir))(struct cf_list *, void *)
{
	size_t i;

	for (i = 0; i < ARRAYLEN(rcf_tdf); i++) {
		if (rcf_tdf[i].type == dir)
			return rcf_tdf[i].tdf;
	}

	return (void *)0;
}

static int
rcf_cvt_int(int *r, const struct cf_list *n)
{
	if (n->d.num > INT_MAX || n->d.num < INT_MIN)
		return -1;
	*r = (int)n->d.num;
	return 0;
}

static int
rcf_cvt_size_t(size_t *r, const struct cf_list *n)
{
	if ((uintmax_t)n->d.num > SIZE_T_MAX)
		return -1;
	*r = (size_t)n->d.num;
	return 0;
}

static int
rcf_cvt_u32(uint32_t *r, const struct cf_list *n)
{
	if (n->d.num < 0 || (uintmax_t)n->d.num > UINT32_MAX)
		return -1;
	*r = (uint32_t)n->d.num;
	return 0;
}

static int
rcf_fix_u32(struct cf_list *n, uint32_t *num)
{
	if (rcf_check_cft(n, CFT_NUMBER))
		return -1;
	return rcf_cvt_u32(num, n);
}


/*
 * fix the configuration
 * (When this function is re-invoked without rcf_clean(), the configuration
 * is reloaded.)
 */
/*
 * HERMES_DEFINITION_LOOKUP_SEMANTICS LOOK-02: definitions are looked up by
 * name with first-match semantics (rcf_get_cf_policy/ipsec/sa and the
 * remote/selector scans).  The grammar accepts a repeated name, so warn
 * for every later literal duplicate (it is never used); names that only
 * collide after ${} expansion are not detected here.  Behaviour is
 * unchanged: the first definition still wins.
 */
static void
rcf_warn_duplicates(void)
{
	static const char *what[] = { "remote", "selector", "policy",
	    "ipsec", "sa" };
	struct cf_list *heads[5];
	struct cf_list *n, *m;
	int i;

	heads[0] = cf_lists->cf_remote_head;
	heads[1] = cf_lists->cf_selector_head;
	heads[2] = cf_lists->cf_policy_head;
	heads[3] = cf_lists->cf_ipsec_head;
	heads[4] = cf_lists->cf_sa_head;
	for (i = 0; i < 5; i++) {
		for (n = heads[i]; n; n = n->nexts) {
			if (n->type != CFT_STRING || n->d.str == NULL)
				continue;
			for (m = heads[i]; m != n; m = m->nexts) {
				if (m->type == CFT_STRING && m->d.str &&
				    strcmp(m->d.str, n->d.str) == 0) {
					plog(PLOG_INTWARN, PLOGLOC, NULL,
					    "%s %s at %d in %s is ignored: "
					    "already defined at %d in %s\n",
					    what[i], n->d.str, n->lineno,
					    n->file, m->lineno, m->file);
					break;
				}
			}
		}
	}
}

int
rcf_read(const char *file, int flag)
{
	struct rcf_setval *new_setval = 0;
	struct rcf_default *new_default = 0;
	struct rcf_interface *new_interface = 0;
	struct rcf_resolver *new_resolver = 0;
	struct rcf_remote *new_remote = 0;
	struct rcf_selector *new_selector = 0;
	struct rcf_addresspool *new_addresspool = 0;

	new_setval = NULL;
	new_default = NULL;
	new_interface = NULL;
	new_resolver = NULL;
	new_remote = NULL;
	new_selector = NULL;

	if (rcf_init(flag))
		return -1;

	if (rcf_parse(file)) {
		rcf_clean_cf();
		return -1;
	}
	rcf_warn_duplicates();

	/*
	 * "setval" must be inserted before other directive parsing.
	 *
	 * rcf_setval is used only when rcf_fix_*()ing, and already has
	 * been freed by rcf_clean() in the previous rcf_read();
	 * so no need to save.
	 */
	if (rcf_fix_setval(&new_setval)) {
		rcf_clean_setval_list(new_setval);
		rcf_clean_cf();
		return -1;
	}
	rcf_setval_head = new_setval;

	if (rcf_fix_default(&new_default) ||
	    rcf_fix_interface(&new_interface) ||
	    rcf_fix_resolver(&new_resolver) ||
	    rcf_fix_remote(&new_remote) ||
	    rcf_fix_selector(&new_selector) ||
	    rcf_fix_addresspool(&new_addresspool)) {
		rcf_setval_head = NULL;
		rcf_clean_cf();
		rcf_clean_setval_list(new_setval);
		rcf_clean_default_list(new_default);
		rcf_clean_interface_list(new_interface);
		rcf_clean_resolver_list(new_resolver);
		rcf_clean_remote_list(new_remote);
		rcf_clean_selector_list(new_selector);
		rcf_clean_addresspool_list(new_addresspool);
		return -1;
	}

	rcf_clean_cf();
	rcf_clean();	/* rcf_setval_head (== new_setval) is freed here */
	rcf_default_head = new_default;
	rcf_interface_head = new_interface;
	rcf_resolver_head = new_resolver;
	rcf_remote_head = new_remote;
	rcf_selector_head = new_selector;
	rcf_addresspool_head = new_addresspool;

	return 0;
}

/*
 * clean the configuration trees
 */
int
rcf_clean(void)
{
	rcf_clean_setval_list(rcf_setval_head);
	rcf_clean_default_list(rcf_default_head);
	rcf_clean_interface_list(rcf_interface_head);
	rcf_clean_resolver_list(rcf_resolver_head);
	rcf_clean_remote_list(rcf_remote_head);
	rcf_clean_selector_list(rcf_selector_head);
	rcf_clean_addresspool_list(rcf_addresspool_head);

	rcf_setval_head = 0;
	rcf_default_head = 0;
	rcf_interface_head = 0;
	rcf_resolver_head = 0;
	rcf_remote_head = 0;
	rcf_selector_head = 0;
	rcf_addresspool_head = 0;

	return 0;
}


/*
 * fix setval definitions
 */
static int
rcf_fix_setval(struct rcf_setval **dst)
{
	struct rcf_setval *new_head = 0, *new, *p;
	struct cf_list *n;

	for (n = cf_lists->cf_setval_head; n; n = n->nexts) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			    "no memory at %d in %s\n", n->lineno, n->file);
			goto err;
		}
		if (rcf_fix_string(n, &new->sym))
			goto err;
		if (rcf_fix_string(n->nextp, &new->val))
			goto err;
		for (p = new_head; p && p->next; p = p->next)
			;
		if (p)
			p->next = new;
		else
			new_head = new;
	}
	*dst = new_head;

	return 0;

    err:
	rcf_clean_setval(new);
	rcf_clean_setval_list(new_head);

	return -1;
}

static void
rcf_clean_setval_list(struct rcf_setval *head)
{
	struct rcf_setval *n, *next;

	for (n = head; n; n = next) {
		next = n->next;
		rcf_clean_setval(n);
	}
}

static void
rcf_clean_setval(struct rcf_setval *head)
{
	if (!head)
		return;
	rc_vfree(head->sym);
	rc_vfree(head->val);
	rc_free(head);
}


/*
 * fix interface definitions
 */
static int
rcf_fix_interface(struct rcf_interface **dst)
{
	struct rcf_interface *new;
	struct cf_list *n;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL, "no memory\n");
		return -1;
	}
	for (n = cf_lists->cf_interface_head; n; n = n->nexts)
		RCF_CALL_TDF(n, new);
	*dst = new;

	return 0;

    err:
	rcf_clean_interface_list(new);

	return -1;
}

static void
rcf_clean_interface_list(struct rcf_interface *head)
{
	if (!head)
		return;
	rcf_clean_addrlist(head->ike);
	rcf_clean_addrlist(head->kink);
	rcf_clean_addrlist(head->spmd);
	rc_vfree(head->spmd_if_passwd);
	rc_free(head);
}

static int
rcf_fix_if_ike(struct cf_list *head, void *dst0)
{
	struct rcf_interface *dst = (struct rcf_interface *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FQDN | RCT_ADDR_MACRO;

	if (rcf_check_cfd(head, CFD_IF_IKE))
		return -1;
	if (dst->ike) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "error interface ike already existed "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	if (rcf_fix_addrlist(head->nextp, &dst->ike, RC_PORT_ANY, flag))
		return -1;

	return 0;
}

static int
rcf_fix_if_kink(struct cf_list *head, void *dst0)
{
	struct rcf_interface *dst = (struct rcf_interface *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FQDN | RCT_ADDR_MACRO;

	if (rcf_check_cfd(head, CFD_IF_KINK))
		return -1;
	if (dst->kink) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "interface kink already existed "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	if (rcf_fix_addrlist(head->nextp, &dst->kink, RC_PORT_KINK, flag))
		return -1;

	return 0;
}

static int
rcf_fix_if_spmd(struct cf_list *head, void *dst0)
{
	struct rcf_interface *dst = (struct rcf_interface *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FILE;

	if (rcf_check_cfd(head, CFD_IF_SPMD))
		return -1;
	/* this function should be called once in parsing a config file */
	if (dst->spmd) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "interface spmd already existed "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	if (rcf_fix_addrlist(head->nextp, &dst->spmd, RC_PORT_SPMD, flag))
		return -1;

	return 0;
}

static int
rcf_fix_if_spmd_passwd(struct cf_list *head, void *dst0)
{
	struct rcf_interface *dst = (struct rcf_interface *)dst0;

	if (rcf_check_cfd(head, CFD_IF_SPMD_PASSWD))
		return -1;
	/* this function should be called once in parsing a config file */
	if (dst->spmd_if_passwd) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "spmd interface password already existed "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}

	if (rcf_fix_string_replace(head->nextp, &dst->spmd_if_passwd))
		return -1;

	return 0;
}

static int
rcf_fix_if_bypass(struct cf_list *head, void *dst0)
{
	struct rcf_interface *dst = (struct rcf_interface *)dst0;

	if (rcf_check_cfd(head, CFD_IF_BYPASS))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->application_bypass))
		return -1;

	return 0;
}


/*
 * fix resolver definitions
 */
static int
rcf_fix_resolver(struct rcf_resolver **dst)
{
	struct rcf_resolver *new;
	struct cf_list *n;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL, "no memory\n");
		return -1;
	}
	for (n = cf_lists->cf_resolver_head; n; n = n->nexts)
		RCF_CALL_TDF(n, new);
	*dst = new;

	return 0;

    err:
	rcf_clean_resolver_list(new);

	return -1;
}

static void
rcf_clean_resolver_list(struct rcf_resolver *n)
{
	if (!n)
		return;
	rcf_clean_addrlist(n->nameserver);
	rcf_clean_addrlist(n->dns_query);
	rc_free(n);
}

static int
rcf_fix_nameserver(struct cf_list *head, void *dst0)
{
	struct rcf_resolver *dst = (struct rcf_resolver *)dst0;
	int flag = RCT_ADDR_INET;

	if (rcf_check_cfd(head, CFD_NAMESERVER))
		return -1;
	/* this function should be called once in parsing a config file */
	if (dst->nameserver) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "nameserver already existed "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	if (rcf_fix_addrlist(head->nextp, &dst->nameserver, RC_PORT_NS, flag))
		return -1;

	return 0;
}

static int
rcf_fix_dns_query(struct cf_list *head, void *dst0)
{
	struct rcf_resolver *dst = (struct rcf_resolver *)dst0;
	int flag = RCT_ADDR_INET;

	if (rcf_check_cfd(head, CFD_DNS_QUERY))
		return -1;
	/* this function should be called once in parsing a config file */
	if (dst->dns_query) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "dns_query already existed "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	if (rcf_fix_addrlist(head->nextp, &dst->dns_query, RC_PORT_NSQUERY, flag))
		return -1;

	return 0;
}

static int
rcf_fix_resolver_enable(struct cf_list *head, void *dst0)
{
	struct rcf_resolver *dst = (struct rcf_resolver *)dst0;

	if (rcf_check_cfd(head, CFD_RESOLVER))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->resolver_enable))
		return -1;

	return 0;
}


/*
 * fix remote definitions
 */
static int
rcf_fix_remote(struct rcf_remote **dst)
{
	struct rcf_remote *new_head = 0, *new, *p;
	struct cf_list *n, *m;

	for (n = cf_lists->cf_remote_head; n; n = n->nexts) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			    "no memory at %d in %s\n", n->lineno, n->file);
			goto err;
		}
		if (rcf_fix_string(n, &new->rm_index))
			goto err;
		for (m = n->nextp; m; m = m->nexts)
			RCF_CALL_TDF(m, new);
		for (p = new_head; p && p->next; p = p->next)
			;
		if (p)
			p->next = new;
		else
			new_head = new;
	}
	*dst = new_head;

	return 0;

    err:
	rcf_clean_remote(new);
	rcf_clean_remote_list(new_head);

	return -1;
}

static void
rcf_clean_remote_list(struct rcf_remote *head)
{
	struct rcf_remote *n, *next;

	for (n = head; n; n = next) {
		next = n->next;
		rcf_clean_remote(n);
	}
}

static void
rcf_clean_remote(struct rcf_remote *n)
{
	if (!n)
		return;
	rc_vfree(n->rm_index);
	rcf_clean_kmp(n->ikev1);
	rcf_clean_kmp(n->ikev2);
	rcf_clean_kmp(n->kink);
	rc_vfree(n->sl_index);
	rc_free(n);
}

struct rcf_remote *
rcf_deepcopy_remote(struct rcf_remote *src)
{
	struct rcf_remote *new;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
    err:
		plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
		rcf_clean_remote(new);
		return 0;
	}
	DEEPCOPY_VDUP(src->sl_index, new->sl_index);
	new->initiate_kmp = src->initiate_kmp;
	new->acceptable_kmp = src->acceptable_kmp;
	DEEPCOPY_VDUP(src->rm_index, new->rm_index);
	DEEPCOPY_KMP(src->ikev1, new->ikev1);
	DEEPCOPY_KMP(src->ikev2, new->ikev2);
	DEEPCOPY_KMP(src->kink, new->kink);


	return new;
}

static int
rcf_fix_acceptable_kmp(struct cf_list *head, void *dst0)
{
	struct rcf_remote *dst = (struct rcf_remote *)dst0;
	struct cf_list *n;

	if (rcf_check_cfd(head, CFD_ACCEPTABLE_KMP))
		return -1;
	for (n = head->nextp; n; n = n->nexts) {
		if (rcf_check_cft(n, CFT_VALUE))
			return -1;
		if (!dst->initiate_kmp)
			dst->initiate_kmp = n->d.val;
		switch (n->d.val) {
		case RCT_KMP_IKEV1:
			dst->acceptable_kmp |= RCF_ALLOW_IKEV1;
			break;
		case RCT_KMP_IKEV2:
			dst->acceptable_kmp |= RCF_ALLOW_IKEV2;
			break;
		case RCT_KMP_KINK:
			dst->acceptable_kmp |= RCF_ALLOW_KINK;
			break;
		default:
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "unknown kmp type %s at %d in %s\n",
			    rct2str(n->d.val), n->lineno, n->file);
			return -1;
		}
	}

	return 0;
}

static int
rcf_fix_ikev1(struct cf_list *head, void *dst0)
{
	struct rcf_remote *dst = (struct rcf_remote *)dst0;
	struct cf_list *n;
	struct rcf_kmp *new;

	if (rcf_check_cfd(head, CFD_IKEV1))
		return -1;
	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL,
		    "no memory at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	new->kmp_proto = RCT_KMP_IKEV1;
	for (n = head->nextp; n; n = n->nexts) {
		RCF_CALL_TDF(n, new);
	}
	dst->ikev1 = new;

	return 0;

    err:
	rcf_clean_kmp(new);

	return -1;
}

static int
rcf_fix_ikev2(struct cf_list *head, void *dst0)
{
	struct rcf_remote *dst = (struct rcf_remote *)dst0;
	struct cf_list *n;
	struct rcf_kmp *new;

	if (rcf_check_cfd(head, CFD_IKEV2))
		return -1;
	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL,
		    "no memory at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	new->kmp_proto = RCT_KMP_IKEV2;
	for (n = head->nextp; n; n = n->nexts)
		RCF_CALL_TDF(n, new);
	dst->ikev2 = new;

	return 0;

    err:
	rcf_clean_kmp(new);

	return -1;
}

static int
rcf_fix_kink(struct cf_list *head, void *dst0)
{
	struct rcf_remote *dst = (struct rcf_remote *)dst0;
	struct cf_list *n;
	struct rcf_kmp *new;

	if (rcf_check_cfd(head, CFD_KINK))
		return -1;
	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL,
		    "no memory at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	new->kmp_proto = RCT_KMP_KINK;
	for (n = head->nextp; n; n = n->nexts)
		RCF_CALL_TDF(n, new);
	dst->kink = new;

	return 0;

    err:
	rcf_clean_kmp(new);

	return -1;
}

static int
rcf_fix_selector_index(struct cf_list *head, void *dst0)
{
	struct rcf_remote *dst = (struct rcf_remote *)dst0;

	if (rcf_check_cfd(head, CFD_SELECTOR_INDEX))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->sl_index))
		return -1;

	return 0;
}

static int
rcf_fix_logmode(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_LOGMODE))
		return -1;
	if (!dst->plog) {
		if ((dst->plog = rc_calloc(1, sizeof(*dst->plog))) == NULL) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			    "no memory at %d in %s\n",
			    head->lineno, head->file);
			return -1;
		}
	}
	if (rcf_fix_value(head->nextp, &dst->plog->logmode))
		return -1;

	return 0;
}

static int
rcf_fix_logfile(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_LOGFILE))
		return -1;
	if (!dst->plog) {
		if ((dst->plog = rc_calloc(1, sizeof(*dst->plog))) == NULL) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			    "no memory at %d in %s\n",
			     head->lineno, head->file);
			return -1;
		}
	}
	if (rcf_fix_string_replace(head->nextp, &dst->plog->logfile))
		return -1;

	return 0;
}

static int
rcf_fix_passive(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PASSIVE))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->passive))
		return -1;

	return 0;
}

static int
rcf_fix_use_coa(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_USE_COA))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->use_coa))
		return -1;

	return 0;
}

static int
rcf_fix_peers_ipaddr(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FQDN | RCT_ADDR_MACRO;

	if (rcf_check_cfd(head, CFD_PEERS_IPADDR))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->peers_ipaddr, RC_PORT_ANY, flag))
		return -1;

	return 0;
}

static int
rcf_fix_peers_kmp_port(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	rc_vchar_t *v = 0;
	const char *str;
	char *ep = "";
	long port;

	if (rcf_check_cfd(head, CFD_PEERS_KMP_PORT))
		return -1;
	/*
	 * copy-audit 2026-11-28: the grammar only produces
	 * "peers_kmp_port <string>;", but this setter used to demand a
	 * CFT_NUMBER, so every configured value was rejected.  Accept the
	 * string the grammar gives and require a whole decimal port 1..65535.
	 */
	if (rcf_fix_string(head->nextp, &v))
		return -1;
	str = rc_vmem2str(v);
	errno = 0;
	port = (str != NULL && *str >= '0' && *str <= '9') ?
	    strtol(str, &ep, 10) : -1;
	if (port < 1 || port > 65535 || errno || *ep != '\0') {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "invalid peers_kmp_port at %d in %s\n",
		    head->lineno, head->file);
		rc_vfree(v);
		return -1;
	}
	rc_vfree(v);
	dst->peers_kmp_port = (int)port;

	return 0;
}

static int
rcf_fix_verify_id(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_VERIFY_ID))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->verify_id))
		return -1;

	return 0;
}

static int
rcf_fix_verify_pubkey(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_VERIFY_PUBKEY))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->verify_pubkey))
		return -1;

	return 0;
}

static int
rcf_fix_send_cert(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SEND_CERT))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->send_cert))
		return -1;

	return 0;
}

static int
rcf_fix_send_cert_req(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SEND_CERT_REQ))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->send_cert_req))
		return -1;

	return 0;
}

static int
rcf_fix_nonce_size(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_NONCE_SIZE))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->nonce_size))
		return -1;

	return 0;
}

static int
rcf_fix_initial_contact(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_INITIAL_CONTACT))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->initial_contact))
		return -1;

	return 0;
}

static int
rcf_fix_support_proxy(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SUPPORT_PROXY))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->support_proxy))
		return -1;

	return 0;
}

static int
rcf_fix_my_id(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MY_ID))
		return -1;
	if (rcf_fix_idlist(head->nextp, &dst->my_id))
		return -1;

	return 0;
}

static int
rcf_fix_multi_auth_second_id(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MULTI_AUTH_SECOND_ID))
		return -1;
	if (rcf_fix_idlist(head->nextp, &dst->multi_auth_second_id))
		return -1;

	return 0;
}

static int
rcf_fix_peers_id(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PEERS_ID))
		return -1;
	if (rcf_fix_idlist(head->nextp, &dst->peers_id))
		return -1;

	return 0;
}

static int
rcf_fix_selector_check(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SELECTOR_CHECK))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->selector_check))
		return -1;

	return 0;
}

static int
rcf_fix_proposal_check(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PROPOSAL_CHECK))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->proposal_check))
		return -1;

	return 0;
}

static int
rcf_fix_random_pad_content(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_RANDOM_PAD_CONTENT))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->random_pad_content))
		return -1;

	return 0;
}

static int
rcf_fix_random_padlen(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_RANDOM_PADLEN))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->random_padlen))
		return -1;

	return 0;
}

static int
rcf_fix_max_padlen(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MAX_PADLEN))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->max_padlen))
		return -1;

	return 0;
}

static int
rcf_fix_max_retry_to_send(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MAX_RETRY_TO_SEND))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->max_retry_to_send))
		return -1;

	return 0;
}

static int
rcf_fix_interval_to_send(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_INTERVAL_TO_SEND))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->interval_to_send))
		return -1;

	return 0;
}

static int
rcf_fix_times_per_send(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_TIMES_PER_SEND))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->times_per_send))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_sa_lifetime_time(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_SA_LIFETIME_TIME))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->kmp_sa_lifetime_time))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_sa_lifetime_byte(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_SA_LIFETIME_BYTE))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->kmp_sa_lifetime_byte))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_sa_nego_time_limit(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_SA_NEGO_TIME_LIMIT))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->kmp_sa_nego_time_limit))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_sa_grace_period(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_SA_GRACE_PERIOD))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->kmp_sa_grace_period))
		return -1;

	return 0;
}

static int
rcf_fix_ipsec_sa_nego_time_limit(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_IPSEC_SA_NEGO_TIME_LIMIT))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->ipsec_sa_nego_time_limit))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_enc_alg(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_ENC_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->kmp_enc_alg))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_hash_alg(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_HASH_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->kmp_hash_alg))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_prf_alg(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_PRF_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->kmp_prf_alg))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_auth_method(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_AUTH_METHOD))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->kmp_auth_method))
		return -1;

	return 0;
}

static int
rcf_fix_kmp_dh_group(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_KMP_DH_GROUP))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->kmp_dh_group))
		return -1;

	return 0;
}

static int
rcf_fix_exchange_mode(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_EXCHANGE_MODE))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->exchange_mode))
		return -1;

	return 0;
}

static int
rcf_fix_my_gssapi_id(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MY_GSSAPI_ID))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->my_gssapi_id))
		return -1;

	return 0;
}

static int
rcf_fix_cookie_required(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_COOKIE_REQUIRED))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->cookie_required))
		return -1;

	return 0;
}

static int
rcf_fix_addke_required(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ADDKE_REQUIRED))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->addke_required))
		return -1;

	return 0;
}

static int
rcf_fix_addke_alg(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ADDKE_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->addke_offer))
		return -1;

	return 0;
}

static int
rcf_fix_parent_child_strength(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PARENT_CHILD_STRENGTH))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->parent_child_strength))
		return -1;

	return 0;
}

static int
rcf_fix_addke_unrequested(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ADDKE_UNREQUESTED))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->addke_unrequested))
		return -1;

	return 0;
}

/* allow_nsa_deprecated / allow_rfc_deprecated (on|off): see rc_type.h */
static int
rcf_fix_allow_nsa_deprecated(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ALLOW_NSA_DEPRECATED))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->allow_nsa_deprecated))
		return -1;

	return 0;
}

static int
rcf_fix_allow_rfc_deprecated(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ALLOW_RFC_DEPRECATED))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->allow_rfc_deprecated))
		return -1;

	return 0;
}

static int
rcf_fix_offer_intermediate(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_OFFER_INTERMEDIATE))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->offer_intermediate))
		return -1;

	return 0;
}

static int
rcf_fix_offer_sig_hash_algorithms(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_OFFER_SIG_HASH_ALGORITHMS))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->offer_sig_hash_algorithms))
		return -1;

	return 0;
}

static int
rcf_fix_sig_hash_rsa_pss(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SIG_HASH_RSA_PSS))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->sig_hash_rsa_pss))
		return -1;

	return 0;
}

static int
rcf_fix_childless(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_CHILDLESS))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->childless))
		return -1;

	return 0;
}

/* natt_follow_mapping (on|off): see rc_type.h */
static int
rcf_fix_natt_follow_mapping(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_NATT_FOLLOW_MAPPING))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->natt_follow_mapping))
		return -1;

	return 0;
}

/* esp_tcp_encap (on|off): see rc_type.h.  ESP-in-TCP (espintcp) child install,
 * independent of the IKE transport knob (tcp_encap). */
static int
rcf_fix_esp_tcp_encap(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ESP_TCP_ENCAP))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->esp_tcp_encap))
		return -1;

	return 0;
}

/* tcp_encap (on|off): see rc_type.h */
static int
rcf_fix_tcp_encap(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_TCP_ENCAP))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->tcp_encap))
		return -1;

	return 0;
}

static int
rcf_fix_require_config(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_REQUIRE_CONFIG))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->require_config))
		return -1;

	return 0;
}

static int
rcf_fix_use_ppk(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_USE_PPK))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->use_ppk))
		return -1;

	return 0;
}

static int
rcf_fix_ppk_mandatory(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PPK_MANDATORY))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->ppk_mandatory))
		return -1;

	return 0;
}

static int
rcf_fix_ppk_id(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PPK_ID))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->ppk_id))
		return -1;

	return 0;
}

static int
rcf_fix_send_peers_id(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SEND_PEERS_ID))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->send_peers_id))
		return -1;

	return 0;
}

static int
rcf_fix_nat_traversal(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_NAT_TRAVERSAL))
		return -1;
	if (rcf_check_cft(head->nextp, CFT_VALUE))
		return -1;
	if (head->nextp->d.val == RCT_NATT_FORCE) {
		dst->nat_traversal = RCT_NATT_FORCE;
		return 0;
	}
	if (rcf_fix_boolean(head->nextp, &dst->nat_traversal))
		return -1;

	return 0;
}

static int
rcf_fix_natd_public_address(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FQDN;

	if (rcf_check_cfd(head, CFD_NATD_PUBLIC_ADDRESS))
		return -1;
	/*
	 * Externally-visible address:port for NAT_DETECTION_SOURCE_IP
	 * digests when this responder sits behind any NAT (incl.
	 * hairpin).  NULL default = report the socket address, which
	 * is correct whenever the responder has a public IP.
	 */
	if (rcf_fix_addrlist(head->nextp, &dst->natd_public_address,
	    RC_PORT_IKE_NATT, flag))
		return -1;

	return 0;
}

static int
rcf_fix_my_principal(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MY_PRINCIPAL))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->my_principal))
		return -1;

	return 0;
}

static int
rcf_fix_peers_principal(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PEERS_PRINCIPAL))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->peers_principal))
		return -1;

	return 0;
}

static int
rcf_fix_need_pfs(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_NEED_PFS))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->need_pfs))
		return -1;

	return 0;
}

static int
rcf_fix_my_public_key(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MY_PUBLIC_KEY))
		return -1;
	if (rcf_fix_pklist(head->nextp, &dst->my_pubkey, 1))
		return -1;

	return 0;
}

static int
rcf_fix_peers_public_key(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PEERS_PUBLIC_KEY))
		return -1;
	if (rcf_fix_pklist(head->nextp, &dst->peers_pubkey, 0))
		return -1;

	return 0;
}

static int
rcf_fix_pre_shared_key(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_PRE_SHARED_KEY))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->pre_shared_key))
		return -1;

	return 0;
}

static int
rcf_fix_redirect_to(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_REDIRECT_TO))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->redirect_to))
		return -1;

	return 0;
}

static int
rcf_fix_cert_validate(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_CERT_VALIDATE))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->cert_validate))
		return -1;

	return 0;
}

static int
rcf_fix_ca_file(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_CA_FILE))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->ca_file))
		return -1;

	return 0;
}

static int
rcf_fix_cert_trust_system(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_CERT_TRUST_SYSTEM))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->cert_trust_system))
		return -1;

	return 0;
}

static int
rcf_fix_allow_wildcard_cert(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ALLOW_WILDCARD_CERT))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->allow_wildcard_cert))
		return -1;

	return 0;
}

static int
rcf_fix_cert_cn_fallback(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_CERT_CN_FALLBACK))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->cert_cn_fallback))
		return -1;

	return 0;
}

static int
rcf_fix_accept_redirect(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ACCEPT_REDIRECT))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->accept_redirect))
		return -1;

	return 0;
}

static int
rcf_fix_redirect_max(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_REDIRECT_MAX))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->redirect_max))
		return -1;

	return 0;
}

static int
rcf_fix_redirect_period(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_REDIRECT_PERIOD))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->redirect_period))
		return -1;

	return 0;
}

static int
rcf_fix_accept_dns_domain(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ACCEPT_DNS_DOMAIN))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->accept_dns_domain))
		return -1;

	return 0;
}

static int
rcf_fix_cert_intermediates(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_CERT_INTERMEDIATES))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->cert_intermediates))
		return -1;

	return 0;
}

static int
rcf_fix_legacy_split_netmask(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_LEGACY_SPLIT_NETMASK))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->legacy_split_netmask))
		return -1;

	return 0;
}

static int
rcf_fix_multiple_auth(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MULTIPLE_AUTH))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->multiple_auth))
		return -1;
	return 0;
}

static int
rcf_fix_auth_lifetime(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_AUTH_LIFETIME))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->auth_lifetime))
		return -1;
	/* RFC 4478 s3: a 4-octet unsigned seconds value; 0 would ask the
	 * peer to reauthenticate immediately, which is never meant */
	if (dst->auth_lifetime <= 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "%s:%d: auth_lifetime must be > 0\n",
		    head->file, head->lineno);
		return -1;
	}
	return 0;
}

static int
rcf_fix_ikeauth_child_dh(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_IKEAUTH_CHILD_DH))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->ikeauth_child_dh))
		return -1;

	return 0;
}

/* mobike_initiate (on|off): see rc_type.h */
static int
rcf_fix_mobike_initiate(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MOBIKE_INITIATE))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->mobike_initiate))
		return -1;
	return 0;
}

static int
rcf_fix_honor_auth_lifetime(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_HONOR_AUTH_LIFETIME))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->honor_auth_lifetime))
		return -1;
	return 0;
}

static int
rcf_fix_radius_server(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_RADIUS_SERVER))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->radius_server))
		return -1;

	return 0;
}

static int
rcf_fix_radius_port(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_RADIUS_PORT))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->radius_port))
		return -1;

	return 0;
}

static int
rcf_fix_session_resumption(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_USE_SESSION_RESUMPTION))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->use_session_resumption))
		return -1;

	return 0;
}

static int
rcf_fix_session_resume_key(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SESSION_RESUME_TICKET_KEY))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->session_resume_ticket_key))
		return -1;

	return 0;
}

static int
rcf_fix_session_resume_lifetime(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SESSION_RESUME_TICKET_LIFETIME))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->session_resume_ticket_lifetime))
		return -1;

	return 0;
}

static int
rcf_fix_radius_secret_file(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_RADIUS_SECRET_FILE))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->radius_secret_file))
		return -1;

	return 0;
}

static int
rcf_fix_dpd(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_DPD))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->dpd))
		return -1;

	return 0;
}

static int
rcf_fix_dpd_delay(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_DPD_DELAY))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->dpd_interval))
		return -1;

	return 0;
}

static int
rcf_fix_dpd_retry(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_DPD_RETRY))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->dpd_retry))
		return -1;

	return 0;
}

static int
rcf_fix_dpd_maxfail(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_DPD_MAXFAIL))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->dpd_maxfails))
		return -1;

	return 0;
}

static int
rcf_fix_mobility_role(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MOBILITY_ROLE))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->mobility_role))
		return -1;

	return 0;
}

static int
rcf_fix_script(struct cf_list *head, void *dst0)
{
	struct cf_list	*s;
	size_t script;
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_SCRIPT))
		return -1;
	for (s = head->nextp; s; s = s->nextp) {
		if (rcf_check_cft(s, CFT_NUMBER))
			return -1;
		if (rcf_cvt_size_t(&script, s))
			return -1;
		if (rcf_check_cft(s->nexts, CFT_STRING))
			return -1;
		/* HERMES_HOOK_SCRIPT_PARSER HP-02: never trust the grammar alone */
		if (script >= SCRIPT_NUM) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "script event %zu out of range at %d in %s\n",
			    script, s->lineno, s->file);
			return -1;
		}
		/*
		 * HP-01: a repeated event keeps last-wins semantics but must
		 * release the string it replaces.  rc_strex() publishes only
		 * on success, so expand into a temporary first.
		 */
		{
			char *str;

			if (rc_strex(s->nexts->d.str, &str))
				return -1;
			rc_free(dst->script[script]);
			dst->script[script] = str;
		}
	}
	return 0;
}

static int
rcf_fix_use_addresspool(struct cf_list *head, void *dst0)
{
	struct rcf_kmp *dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_ADDRESSPOOL))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->addresspool))
		return -1;
	return 0;
}

static int
rcf_fix_request(struct cf_list *head, void *dst0)
{
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_REQUEST))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->config_request))
		return -1;
	return 0;
}

static int
rcf_fix_dns(struct cf_list *head, void *dst0)
{
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_DNS))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->cfg_dns, 0, 0))
		return -1;
	return 0;
}

static int
rcf_fix_nbns(struct cf_list *head, void *dst0)
{
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_NBNS))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->cfg_nbns, 0, 0))
		return -1;
	return 0;
}

static int
rcf_fix_dhcp(struct cf_list *head, void *dst0)
{
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_DHCP))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->cfg_dhcp, 0, 0))
		return -1;
	return 0;
}

static int
rcf_fix_application_version(struct cf_list *head, void *dst0)
{
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_APPLICATION_VERSION))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->application_version))
		return -1;
	return 0;
}

static int
rcf_fix_dns_domain(struct cf_list *head, void *dst0)
{
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_DNS_DOMAIN))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->dns_domain))
		return -1;
	return 0;
}

static int
rcf_fix_dnssec_ta(struct cf_list *head, void *dst0)
{
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_DNSSEC_TA))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->dnssec_ta))
		return -1;
	return 0;
}

static int
rcf_fix_mip6_home_prefix(struct cf_list *head, void *dst0)
{
	struct rcf_kmp	*dst = (struct rcf_kmp *)dst0;

	if (rcf_check_cfd(head, CFD_MIP6_HOME_PREFIX))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->cfg_mip6prefix, 0, 0))
		return -1;
	return 0;
}


/*
 * fix select definitions
 */
static int
rcf_fix_selector(struct rcf_selector **dst)
{
	struct rcf_selector *new_head = 0, *new, *p;
	struct cf_list *n, *m;

	for (n = cf_lists->cf_selector_head; n; n = n->nexts) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			    "no memory at %d in %s\n", n->lineno, n->file);
			goto err;
		}
		if (rcf_fix_string(n, &new->sl_index))
			goto err;
		/* set the default */
		new->upper_layer_protocol = RC_PROTO_ANY;
		/* fix each directive */
		for (m = n->nextp; m; m = m->nexts) {
			if (m->d.dir != CFD_UPPER_LAYER_PROTOCOL)
				RCF_CALL_TDF(m, new);
		}
		/* fix upper_layer_protocol directive */
		for (m = n->nextp; m; m = m->nexts) {
			if (m->d.dir == CFD_UPPER_LAYER_PROTOCOL)
				RCF_CALL_TDF(m, new);
		}
		/* append it to the list */
		for (p = new_head; p && p->next; p = p->next)
			;
		if (p)
			p->next = new;
		else
			new_head = new;
	}
	*dst = new_head;

	return 0;

    err:
	rcf_clean_selector(new);
	rcf_clean_selector_list(new_head);

	return -1;
}

static void
rcf_clean_selector_list(struct rcf_selector *head)
{
	struct rcf_selector *n, *next;

	for (n = head; n; n = next) {
		next = n->next;
		rcf_clean_selector(n);
	}
}

static void
rcf_clean_selector(struct rcf_selector *n)
{
	if (!n)
		return;
	rc_vfree(n->sl_index);
	rcf_clean_addrlist(n->src);
	rcf_clean_addrlist(n->dst);
	rc_vfree(n->tagged);	/* HERMES_SELECTOR_COPY_CLEANUP SCOPY-01 */
	rcf_clean_policy(n->pl);
	rc_free(n);
}

static int
rcf_fix_selector_order(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;

	if (rcf_check_cfd(head, CFD_SELECTOR_ORDER))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->order))
		return -1;

	return 0;
}

static struct rcf_selector *
rcf_deepcopy_selector(struct rcf_selector *src)
{
	struct rcf_selector *new;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
    err:
		plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
		rcf_clean_selector(new);
		return 0;
	}
	DEEPCOPY_VDUP(src->sl_index, new->sl_index);
	new->order = src->order;
	new->direction = src->direction;
	new->upper_layer_protocol = src->upper_layer_protocol;
	new->next_header_including = src->next_header_including;
	new->reqid = src->reqid;
	DEEPCOPY_ADDRLIST(src->src, new->src);
	DEEPCOPY_ADDRLIST(src->dst, new->dst);
	DEEPCOPY_VDUP(src->tagged, new->tagged);
	DEEPCOPY_POLICY(src->pl, new->pl);

	return new;
}

static int
rcf_fix_direction(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;

	if (rcf_check_cfd(head, CFD_DIRECTION))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->direction))
		return -1;

	return 0;
}

static int
rcf_fix_srcaddr(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FQDN | RCT_ADDR_MACRO;

	if (rcf_check_cfd(head, CFD_SRCADDR))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->src, RC_PORT_ANY, flag))
		return -1;

	return 0;
}

static int
rcf_fix_dstaddr(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FQDN | RCT_ADDR_MACRO;

	if (rcf_check_cfd(head, CFD_DSTADDR))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->dst, RC_PORT_ANY, flag))
		return -1;

	return 0;
}

static int
rcf_fix_upper_layer_protocol(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;
	struct cf_list *n;
	struct rc_addrlist *al;
	rc_vchar_t *proto;

	if (rcf_check_cfd(head, CFD_UPPER_LAYER_PROTOCOL))
		return -1;
	if (rcf_fix_string(head->nextp, &proto))
		return -1;
	if (rcf_setproto(proto, &dst->upper_layer_protocol)) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "unknown protocol %.*s at %d in %s\n",
		    (int)proto->l, proto->s, head->lineno, head->file);
		rc_vfree(proto);
		return -1;
	}
	rc_vfree(proto);

	/*
	 * HERMES_SELECTOR_ULP_PARAMETERS: ICMP/ICMPv6 take "type [code]",
	 * Mobility Header takes "type"; the values travel in the selector
	 * src/dst port fields, which the backends hand to the kernel as the
	 * 8-bit type/code (0 is the "any" wildcard of those fields).
	 * ULP-01: each value is checked against 0..255 once, before (and
	 * independently of) the address nodes it is stored into.
	 * ULP-02: parameters for other protocols are accepted with a warning
	 * and have no effect (historical syntax, kept).
	 * ULP-03: rcf_fix_selector runs this after src/dst are fixed, and the
	 * value is stored on every node of the (expanded) list.
	 */
	switch (dst->upper_layer_protocol) {
	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6:
	case IPPROTO_MH:
	{
		int v[2], nv = 0, maxv, i;

		maxv = dst->upper_layer_protocol == IPPROTO_MH ? 1 : 2;
		for (n = head->nextp->nexts; n && nv < maxv; n = n->nexts) {
			if (n->type != CFT_NUMBER ||
			    rcf_cvt_int(&v[nv], n) == -1 ||
			    v[nv] < 0 || v[nv] > 255) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "ulp parameter must be 0..255 at %d in %s\n",
				    head->lineno, head->file);
				return -1;
			}
			nv++;
		}
		if (n)
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			     "spurious extra ulp parameter at %d in %s\n",
			     head->lineno, head->file);
		for (i = 0; i < nv; i++)
			for (al = i == 0 ? dst->src : dst->dst; al; al = al->next)
				al->port = v[i];
		break;
	}
	default:
		if (head->nextp->nexts)
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			     "spurious extra ulp parameter at %d in %s\n",
			     head->lineno, head->file);
		break;
	}

	return 0;
}

static int
rcf_fix_next_header_including(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;
	rc_vchar_t *proto;

	if (rcf_check_cfd(head, CFD_NEXT_HEADER_INCLUDING))
		return -1;
	if (rcf_fix_string(head->nextp, &proto))
		return -1;
	if (rcf_setproto(proto, &dst->next_header_including)) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "unknown protocol %.*s at %d in %s\n",
		    (int)proto->l, proto->s, head->lineno, head->file);
		rc_vfree(proto);
		return -1;
	}

	rc_vfree(proto);
	return 0;
}

/*
 * Convert an upper-layer / next-header protocol: a number (strtol base 0,
 * so decimal, 0-octal and 0x-hex as before) in the IP protocol domain
 * 0..255, the word "any" (RC_PROTO_ANY), or a protocols(5) name.
 * *num is written only on success (HERMES_PROTOCOL_NUMBER_PARSING
 * PROTO-01/02): empty text, trailing garbage after digits, out-of-range
 * or overflowing numbers and unknown names fail without touching it.
 */
int
rcf_setproto(rc_vchar_t *proto, int *num)
{
	struct protoent *pe;
	const char *name;
	char *bp;
	long v;

	name = rc_vmem2str(proto);
	if (name == NULL)
		return -1;	/* scratch OOM: no proto name (RB-03) */
	if (*name == '\0')
		return -1;	/* PROTO-01: no digits is not zero */
	errno = 0;
	v = strtol(name, &bp, 0);
	if (bp != name && *bp == '\0') {
		/* PROTO-01: fully numeric; range-check before narrowing */
		if (errno == ERANGE || v < 0 || v > 255)
			return -1;
		*num = (int)v;
		return 0;
	}

	/* assuming it is a string */
	if (strcmp("any", name) == 0) {
		*num = RC_PROTO_ANY;
		return 0;
	}
	if ((pe = getprotobyname(name)) == NULL)
		return -1;
	if (pe->p_proto < 0 || pe->p_proto > 255)
		return -1;
	*num = pe->p_proto;

	return 0;
}

static int
rcf_fix_reqid(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;

	if (rcf_check_cfd(head, CFD_REQID))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->reqid))
		return -1;

	return 0;
}

static int
rcf_fix_tagged(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;

	if (rcf_check_cfd(head, CFD_TAGGED))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->tagged))
		return -1;

	return 0;
}

static int
rcf_fix_policy_index(struct cf_list *head, void *dst0)
{
	struct rcf_selector *dst = (struct rcf_selector *)dst0;
	rc_vchar_t *pl_index;

	if (rcf_check_cfd(head, CFD_POLICY_INDEX))
		return -1;
	if (rcf_fix_string(head->nextp, &pl_index))
		return -1;
	/* extended a policy */
	if (rcf_fix_policy(pl_index, &dst->pl)) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "getting a policy failed at %d in %s\n",
		    head->lineno, head->file);
		rc_vfree(pl_index);
		return -1;
	}
	rc_vfree(pl_index);

	return 0;
}


/*
 * fix policy definitions
 */
static int
rcf_fix_policy(rc_vchar_t *pl_index, struct rcf_policy **dst0)
{
	struct rcf_policy *new;
	struct cf_list *head, *n;

	if ((head = rcf_get_cf_policy(pl_index)) == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "no policy for %s\n", rc_vmem2str(pl_index));
		return -1;
	}
	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL, "no memory\n");
		return -1;
	}
	if (rcf_fix_string(head, &new->pl_index))
		goto err;	/* same leak as SA-01/IPC-01 (cfcopy_test) */
	new->install = RCT_BOOL_ON;
	new->initial_child_ke = RCT_ICKE_OFF;
	for (n = head->nextp; n; n = n->nexts)
		RCF_CALL_TDF(n, new);
	if (*dst0)
		rcf_clean_policy(*dst0);
	*dst0 = new;

	return 0;

    err:
	rcf_clean_policy(new);

	return -1;
}

static void
rcf_clean_policy(struct rcf_policy *n)
{
	if (!n)
		return;
	rc_vfree(n->pl_index);
	rc_vfree(n->rm_index);
	rcf_clean_addrlist(n->my_sa_ipaddr);
	rcf_clean_addrlist(n->peers_sa_ipaddr);
	rcf_clean_ipsec_list(n->ips);
	rc_free(n);
}

static struct rcf_policy *
rcf_deepcopy_policy(struct rcf_policy *src)
{
	struct rcf_policy *new;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
    err:
		plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
		rcf_clean_policy(new);
		return 0;
	}
	new->action = src->action;
	new->install = src->install;
	new->ipsec_mode = src->ipsec_mode;
	new->ipsec_level = src->ipsec_level;
	new->initial_child_ke = src->initial_child_ke;
	new->mark = src->mark;
	new->mark_mask = src->mark_mask;
	new->if_id = src->if_id;
	DEEPCOPY_VDUP(src->rm_index, new->rm_index);
	DEEPCOPY_VDUP(src->pl_index, new->pl_index);
	DEEPCOPY_ADDRLIST(src->my_sa_ipaddr, new->my_sa_ipaddr);
	DEEPCOPY_ADDRLIST(src->peers_sa_ipaddr, new->peers_sa_ipaddr);
	DEEPCOPY_IPSEC(src->ips, new->ips);

	return new;
}

static int
rcf_fix_action(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_ACTION))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->action))
		return -1;

	return 0;
}

static int
rcf_fix_install(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_INSTALL))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->install))
		return -1;

	return 0;
}

static int
rcf_fix_remote_index(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_REMOTE_INDEX))
		return -1;
	if (rcf_fix_string_replace(head->nextp, &dst->rm_index))
		return -1;

	return 0;
}

static int
rcf_fix_ipsec_index(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;
	struct cf_list *n;
	rc_vchar_t *ips_index;

	if (rcf_check_cfd(head, CFD_IPSEC_INDEX))
		return -1;
	for (n = head->nextp; n; n = n->nexts) {
		if (rcf_fix_string(n, &ips_index))
			return -1;
		/* extended a policy */
		if (rcf_fix_ipsec(ips_index, &dst->ips)) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "getting a ipsec failed at %d in %s\n",
			    n->lineno, n->file);
			rc_vfree(ips_index);
			return -1;
		}
		rc_vfree(ips_index);
	}

	return 0;
}

static int
rcf_fix_ipsec_mode(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_IPSEC_MODE))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->ipsec_mode))
		return -1;

	return 0;
}

static int
rcf_fix_my_sa_ipaddr(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FQDN | RCT_ADDR_MACRO;

	if (rcf_check_cfd(head, CFD_MY_SA_IPADDR))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->my_sa_ipaddr, RC_PORT_ANY, flag))
		return -1;

	return 0;
}

static int
rcf_fix_peers_sa_ipaddr(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;
	int flag = RCT_ADDR_INET | RCT_ADDR_FQDN | RCT_ADDR_MACRO;

	if (rcf_check_cfd(head, CFD_PEERS_SA_IPADDR))
		return -1;
	if (rcf_fix_addrlist(head->nextp, &dst->peers_sa_ipaddr, RC_PORT_ANY, flag))
		return -1;

	return 0;
}

static int
rcf_fix_ipsec_level(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_IPSEC_LEVEL))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->ipsec_level))
		return -1;

	return 0;
}

static int
rcf_fix_initial_child_ke(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_INITIAL_CHILD_KE))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->initial_child_ke))
		return -1;

	return 0;
}

/*
 * fix ipsec definitions
 */
static int
rcf_fix_ipsec(rc_vchar_t *ips_index, struct rcf_ipsec **dst0)
{
	struct rcf_ipsec *new, *p;
	struct cf_list *head, *n;

	if ((head = rcf_get_cf_ipsec(ips_index)) == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "no ipsec for %s\n", rc_vmem2str(ips_index));
		return -1;
	}
	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL, "no memory\n");
		return -1;
	}
	if (rcf_fix_string(head, &new->ips_index))
		goto err;	/* HERMES_IPSEC_PROPOSAL_CONSTRUCTION IPC-01 */
	for (n = head->nextp; n; n = n->nexts)
		RCF_CALL_TDF(n, new);
	for (p = *dst0; p && p->next; p = p->next)
		;
	if (p)
		p->next = new;
	else
		*dst0 = new;

	return 0;

    err:
	rcf_clean_ipsec_list(new);

	return -1;
}

static void
rcf_clean_ipsec_list(struct rcf_ipsec *head)
{
	struct rcf_ipsec *n, *next;

	for (n = head; n; n = next) {
		next = n->next;
		rcf_clean_ipsec(n);
	}
}

static struct rcf_ipsec *
rcf_deepcopy_ipsec(struct rcf_ipsec *src)
{
	struct rcf_ipsec *new_head = 0, *new = 0, *p, *n;

	for (n = src; n; n = n->next) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
    err:
			plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
			rcf_clean_ipsec(new);
			rcf_clean_ipsec_list(new_head);
			return 0;
		}
		new->ipsec_sa_lifetime_time = n->ipsec_sa_lifetime_time;
		new->ipsec_sa_lifetime_byte = n->ipsec_sa_lifetime_byte;
		new->ext_sequence = n->ext_sequence;
		DEEPCOPY_VDUP(n->ips_index, new->ips_index);
		DEEPCOPY_SA(n->sa_ah, new->sa_ah);
		DEEPCOPY_SA(n->sa_esp, new->sa_esp);
		DEEPCOPY_SA(n->sa_ipcomp, new->sa_ipcomp);
		for (p = new_head; p && p->next; p = p->next)
			continue;
		if (p)
			p->next = new;
		else
			new_head = new;
	}
	return new_head;
}

static void
rcf_clean_ipsec(struct rcf_ipsec *n)
{
	if (!n)
		return;
	rc_vfree(n->ips_index);
	rcf_clean_sa(n->sa_ah);
	rcf_clean_sa(n->sa_esp);
	rcf_clean_sa(n->sa_ipcomp);
	rc_free(n);
}

static int
rcf_fix_ipsec_sa_lifetime_time(struct cf_list *head, void *dst0)
{
	struct rcf_ipsec *dst = (struct rcf_ipsec *)dst0;

	if (rcf_check_cfd(head, CFD_IPSEC_SA_LIFETIME_TIME))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->ipsec_sa_lifetime_time))
		return -1;

	return 0;
}

static int
rcf_fix_ipsec_sa_lifetime_byte(struct cf_list *head, void *dst0)
{
	struct rcf_ipsec *dst = (struct rcf_ipsec *)dst0;

	if (rcf_check_cfd(head, CFD_IPSEC_SA_LIFETIME_BYTE))
		return -1;
	if (rcf_fix_number(head->nextp, &dst->ipsec_sa_lifetime_byte))
		return -1;

	return 0;
}

static int
rcf_fix_ext_sequence(struct cf_list *head, void *dst0)
{
	struct rcf_ipsec *dst = (struct rcf_ipsec *)dst0;

	if (rcf_check_cfd(head, CFD_EXT_SEQUENCE))
		return -1;
	if (rcf_fix_boolean(head->nextp, &dst->ext_sequence))
		return -1;

	return 0;
}

static int
rcf_fix_sa_index(struct cf_list *head, void *dst0)
{
	struct rcf_ipsec *dst = (struct rcf_ipsec *)dst0;
	struct cf_list *n;
	rc_vchar_t *sa_index;
	struct rcf_sa *sa_tmp, **sa_dst;

	if (rcf_check_cfd(head, CFD_SA_INDEX))
		return -1;
	for (n = head->nextp; n; n = n->nexts) {
		if (rcf_fix_string(n, &sa_index))
			return -1;
		/* extended a policy */
		if (rcf_fix_sa(sa_index, &sa_tmp)) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "getting an sa at %d in %s\n",
			    n->lineno, n->file);
			rc_vfree(sa_index);
			return -1;
		}
		rc_vfree(sa_index);
		switch (sa_tmp->sa_protocol) {
		case RCT_SATYPE_ESP:
			sa_dst = &dst->sa_esp;
			break;
		case RCT_SATYPE_AH:
			sa_dst = &dst->sa_ah;
			break;
		case RCT_SATYPE_IPCOMP:
			sa_dst = &dst->sa_ipcomp;
			break;
		default:
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "unknown sa_protocol %d at %d in %s\n",
			    sa_tmp->sa_protocol, n->lineno, n->file);
			rcf_clean_sa(sa_tmp);	/* IPC-02 */
			return -1;
		}
		if (*sa_dst) {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "multiple %d defined at %d in %s\n",
			    sa_tmp->sa_protocol, n->lineno, n->file);
			rcf_clean_sa(sa_tmp);	/* IPC-02 */
			return -1;
		}
		*sa_dst = sa_tmp;
	}

	return 0;
}


/*
 * fix sa definitions
 */
static int
rcf_fix_sa(rc_vchar_t *sa_index, struct rcf_sa **dst0)
{
	struct rcf_sa *new;
	struct cf_list *head, *n;

	if ((head = rcf_get_cf_sa(sa_index)) == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "no sa for %s\n", rc_vmem2str(sa_index));
		return -1;
	}
	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL, "no memory\n");
		goto err;
	}
	if (rcf_fix_string(head, &new->sa_index))
		goto err;	/* HERMES_SA_CONFIG_LIFECYCLE SA-01 */
	for (n = head->nextp; n; n = n->nexts)
		RCF_CALL_TDF(n, new);
	*dst0 = new;

	return 0;

    err:
	rcf_clean_sa(new);

	return -1;
}

static void
rcf_clean_sa(struct rcf_sa *n)
{
	if (!n)
		return;
	rc_vfree(n->sa_index);
	rcf_clean_alglist(n->enc_alg);
	rcf_clean_alglist(n->auth_alg);
	rcf_clean_alglist(n->comp_alg);
	rcf_clean_alglist(n->addke_alg);
	rc_free(n);
}

static struct rcf_sa *
rcf_deepcopy_sa(struct rcf_sa *src)
{
	struct rcf_sa *new;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
    err:
		plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
		rcf_clean_sa(new);
		return 0;
	}
	new->sa_protocol = src->sa_protocol;
	new->spi = src->spi;
	memcpy(new->offload_ifname, src->offload_ifname, sizeof(new->offload_ifname));
	new->offload_ifindex = src->offload_ifindex;
	new->offload_flags = src->offload_flags;
	new->offload_dir_set = src->offload_dir_set;
	DEEPCOPY_VDUP(src->sa_index, new->sa_index);
	DEEPCOPY_ALGLIST(src->enc_alg, new->enc_alg);
	DEEPCOPY_ALGLIST(src->auth_alg, new->auth_alg);
	DEEPCOPY_ALGLIST(src->comp_alg, new->comp_alg);
	DEEPCOPY_ALGLIST(src->addke_alg, new->addke_alg);

	return new;
}

static int
rcf_fix_sa_protocol(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;

	if (rcf_check_cfd(head, CFD_SA_PROTOCOL))
		return -1;
	if (rcf_fix_value(head->nextp, &dst->sa_protocol))
		return -1;

	return 0;
}

static int
rcf_fix_esp_enc_alg(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;

	if (rcf_check_cfd(head, CFD_ESP_ENC_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->enc_alg))
		return -1;

	return 0;
}

static int
rcf_fix_esp_auth_alg(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;

	if (rcf_check_cfd(head, CFD_ESP_AUTH_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->auth_alg))
		return -1;

	return 0;
}

static int
rcf_fix_esp_addke_alg(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;

	if (rcf_check_cfd(head, CFD_ESP_ADDKE_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->addke_alg))
		return -1;

	return 0;
}

static int
rcf_fix_ah_addke_alg(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;

	if (rcf_check_cfd(head, CFD_AH_ADDKE_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->addke_alg))
		return -1;

	return 0;
}

static int
rcf_fix_ah_auth_alg(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;

	if (rcf_check_cfd(head, CFD_AH_AUTH_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->auth_alg))
		return -1;

	return 0;
}

static int
rcf_fix_ipcomp_alg(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;

	if (rcf_check_cfd(head, CFD_IPCOMP_ALG))
		return -1;
	if (rcf_fix_alglist(head->nextp, &dst->comp_alg))
		return -1;

	return 0;
}

static int
rcf_fix_spi(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;
	uint32_t spi;

	if (rcf_check_cfd(head, CFD_SPI))
		return -1;
	/*
	 * HERMES_SPI_CONFIG Q2/Q3: an SPI is a full 32-bit value
	 * (RFC 4303 s2.1), so parse it as uint32_t: 0x80000000..0xffffffff
	 * used to be refused by the int conversion, and the field is
	 * uint32_t.  Negative / >32-bit values are refused.  The value is
	 * stored in host order and has no consumer (static_ipsec is not
	 * implemented); 0 and the IANA-reserved 1..255 are only warned
	 * about so existing configs keep loading.
	 */
	if (rcf_fix_u32(head->nextp, &spi)) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "spi must be 0..4294967295 at %d in %s\n",
		    head->lineno, head->file);
		return -1;
	}
	if (spi < 256)
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "spi %u at %d in %s is reserved (RFC 4303 2.1); "
		    "the spi directive is not used by any key manager\n",
		    (unsigned)spi, head->lineno, head->file);
	dst->spi = spi;

	return 0;
}

/* --- mark / if_id (flow selector on rcf_policy) and offload (rcf_sa) --- */

static int
rcf_fix_mark(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;
	struct cf_list *n;
	int has_mask = 0;

	if (rcf_check_cfd(head, CFD_MARK))
		return -1;
	/* brace-block: walk sub-directives (value/mask) into dst */
	for (n = head->nextp; n; n = n->nexts) {
		if (n->type == CFT_DIRECTIVE && n->d.dir == CFD_MARK_MASK)
			has_mask = 1;
		RCF_CALL_TDF(n, dst);
	}
	/* An explicit mask 0 matches nothing and is a silent no-op at emit:
	 * reject it rather than quietly installing a mask nobody wrote. */
	if (has_mask && dst->mark_mask == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "%s:%d: mark mask 0 matches nothing; omit mask for a "
		     "full mask\n", head->file, head->lineno);
		return -1;
	}
	/* omitted mask defaults to full (what `ip xfrm` prints); otherwise a
	 * mark-only directive would be a silent no-op (emit needs mask != 0). */
	if (!has_mask && dst->mark != 0)
		dst->mark_mask = 0xffffffff;
	return 0;

    err:
	return -1;
}

static int
rcf_fix_mark_value(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_MARK_VALUE))
		return -1;
	return rcf_fix_u32(head->nextp, &dst->mark);
}

static int
rcf_fix_mark_mask(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_MARK_MASK))
		return -1;
	return rcf_fix_u32(head->nextp, &dst->mark_mask);
}

static int
rcf_fix_if_id(struct cf_list *head, void *dst0)
{
	struct rcf_policy *dst = (struct rcf_policy *)dst0;

	if (rcf_check_cfd(head, CFD_IF_ID))
		return -1;
	return rcf_fix_u32(head->nextp, &dst->if_id);
}

static int
rcf_fix_offload(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;
	struct cf_list *n;

	if (rcf_check_cfd(head, CFD_OFFLOAD))
		return -1;
	for (n = head->nextp; n; n = n->nexts)
		RCF_CALL_TDF(n, dst);
	/* fail-closed: offload without a device is a silent no-op (the emit is
	 * keyed on offload_ifname); require dev. */
	if (dst->offload_ifname[0] == '\0') {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "offload requires a dev (device) name\n");
		return -1;
	}
	return 0;

    err:
	return -1;
}

static int
rcf_fix_offload_dev(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;

	if (rcf_check_cfd(head, CFD_OFFLOAD_DEV))
		return -1;
	if (rcf_check_cft(head->nextp, CFT_STRING))
		return -1;
	/* fail-closed on an over-long device name */
	if (strlcpy(dst->offload_ifname, head->nextp->d.str,
		   sizeof(dst->offload_ifname)) >= sizeof(dst->offload_ifname))
		return -1;
	return 0;
}

static int
rcf_fix_offload_dir(struct cf_list *head, void *dst0)
{
	struct rcf_sa *dst = (struct rcf_sa *)dst0;
	rc_type v;

	if (rcf_check_cfd(head, CFD_OFFLOAD_DIR))
		return -1;
	/* dir is an MKRCFVAL value (in=2 / out=0), not a NUMBER */
	if (rcf_fix_value(head->nextp, &v))
		return -1;
	dst->offload_flags = (uint8_t)v;	/* XFRM_OFFLOAD_INBOUND bit; 0 = outbound */
	dst->offload_dir_set = 1;		/* omitted dir = offload both */
	return 0;
}


static int
str2addr(rc_vchar_t *str, int *af, uint8_t *addr)
{
	const char	*s;
	void	*a;
	size_t		alen;
	struct addrinfo hint;
	struct addrinfo *info;
	struct addrinfo	*p;
	int		err;
	int		retval = -1;

	s = rc_vmem2str(str);
	hint.ai_flags = AI_NUMERICHOST;
	hint.ai_family = PF_UNSPEC;
	hint.ai_socktype = SOCK_DGRAM;
	hint.ai_protocol = IPPROTO_UDP;
	hint.ai_addrlen = 0;
	hint.ai_canonname = 0;
	hint.ai_addr = 0;
	hint.ai_next = 0;
	err = getaddrinfo(s, NULL, &hint, &info);
	if (err) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "getaddrinfo(%s): %s\n",
		     s, gai_strerror(err));
		return -1;
	} else if (info == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "getaddrinfo(%s) returned null list\n",
		     s);
		return -1;
	}
	for (p = info; p; p = p->ai_next) {
		if (!p->ai_addr)
			continue;

		switch (p->ai_addr->sa_family) {
		case AF_INET:
			a = ((uint8_t *)(void *)p->ai_addr)
			    + offsetof(struct sockaddr_in, sin_addr);
			alen = sizeof(struct in_addr);
			break;
		case AF_INET6:
			a = ((uint8_t *)(void *)p->ai_addr)
			    + offsetof(struct sockaddr_in6, sin6_addr);
			alen = sizeof(struct in6_addr);
			break;
		default:
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			     "ignoring unsupported address (family %d) returned by getaddrinfo(%s)\n",
			     p->ai_addr->sa_family,
			     s);
			continue;
		}

		memcpy(addr, a, alen);
		if (af)
			*af = p->ai_addr->sa_family;
		if (p->ai_next) {
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			     "ignoring extraneous values returned by getaddrinfo(%s)\n",
			     s);
		}
		retval = 0;
		break;
	}
	freeaddrinfo(info);
	return retval;
}

/*
 * expand a CIDR form "addr/prefix" in an addresspool entry into the
 * inclusive usable host range.  The configured pool item stores
 * start/end byte arrays, so on success the network and broadcast
 * addresses of the prefix are omitted (usable hosts only):
 *   IPv4 /24: 10.0.0.1 - 10.0.0.254
 *   IPv6 /64: fd01::1 - fd01::ffff:ffff:ffff:fffe
 * /31 and /32 (or /127,/128) expand to the literal address itself.
 * Returns 0 on success, -1 on malformed input.
 */
static int
addrpool_cidr_expand(const char *s, int *af,
		     uint8_t *start, uint8_t *end)
{
	char *copy, *slash, *p;
	struct addrinfo hint, *info = 0, *ai;
	int err, bits, prefix, hostbits, alen = 0, i;
	size_t slen;
	void *a;
	size_t alen2;
	uint8_t nc[MAX_ADDRESS_LENGTH];
	uint8_t bc[MAX_ADDRESS_LENGTH];

	slen = strlen(s);
	if ((copy = rc_malloc(slen + 1)) == 0)
		return -1;
	memcpy(copy, s, slen);
	copy[slen] = '\0';

	slash = strchr(copy, '/');
	if (slash == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "addresspool entry %s: expected CIDR (addr/prefix)\n", s);
		rc_free(copy);
		return -1;
	}
	*slash++ = '\0';
	for (p = slash; *p; p++) {
		if (*p < '0' || *p > '9') {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			     "addresspool entry %s: bad prefix\n", copy);
			rc_free(copy);
			return -1;
		}
	}
	prefix = atoi(slash);

	memset(&hint, 0, sizeof(hint));
	hint.ai_flags = AI_NUMERICHOST;
	hint.ai_family = PF_UNSPEC;
	hint.ai_socktype = SOCK_DGRAM;
	hint.ai_protocol = IPPROTO_UDP;
	err = getaddrinfo(copy, 0, &hint, &info);
	rc_free(copy);
	if (err) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "getaddrinfo(%s): %s\n", s, gai_strerror(err));
		return -1;
	}
	if (info == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "getaddrinfo(%s) returned null list\n", s);
		freeaddrinfo(info);
		return -1;
	}

	for (ai = info; ai; ai = ai->ai_next) {
		if (!ai->ai_addr)
			continue;
		switch (ai->ai_addr->sa_family) {
		case AF_INET:
			a = ((uint8_t *)(void *)ai->ai_addr)
			    + offsetof(struct sockaddr_in, sin_addr);
			alen2 = sizeof(struct in_addr);
			break;
		case AF_INET6:
			a = ((uint8_t *)(void *)ai->ai_addr)
			    + offsetof(struct sockaddr_in6, sin6_addr);
			alen2 = sizeof(struct in6_addr);
			break;
		default:
			continue;
		}
		if (ai->ai_next) {
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			     "ignoring extraneous values returned by "
			     "getaddrinfo(%s)\n", s);
		}
		*af = ai->ai_addr->sa_family;
		alen = alen2;
		memcpy(start, a, alen);
		break;
	}
	freeaddrinfo(info);
	if (alen == 0) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "addresspool entry %s: no usable address\n", s);
		return -1;
	}

	bits = (*af == AF_INET) ? 32 : 128;
	if (prefix < 0 || prefix > bits) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		     "addresspool entry %s: prefix %d out of range 0..%d\n",
		     s, prefix, bits);
		return -1;
	}
	hostbits = bits - prefix;
	if (hostbits == 0) {
		/* /32 (or /128): the single address itself */
		memcpy(end, start, alen);
		return 0;
	}

	/* network = address masked to prefix; broadcast = network | ~mask */
	memcpy(nc, start, alen);
	memcpy(bc, start, alen);
	for (i = 0; i < alen; i++) {
		int used = prefix - i * 8;
		uint8_t mask;

		if (used >= 8)
			mask = 0xff;
		else if (used <= 0)
			mask = 0x00;
		else
			mask = (uint8_t)(0xff << (8 - used));
		nc[i] &= mask;
		bc[i] |= (uint8_t)~mask;
	}

	if (hostbits == 1) {
		/* /31 (or /127, RFC 3021/6164): both endpoints usable */
		memcpy(start, nc, alen);
		memcpy(end, bc, alen);
		return 0;
	}

	/* usable hosts: network+1 .. broadcast-1 */
	for (i = alen - 1; i >= 0; i--) {
		if (++nc[i] != 0)
			break;
	}
	for (i = alen - 1; i >= 0; i--) {
		if (bc[i]-- != 0)
			break;
	}
	memcpy(start, nc, alen);
	memcpy(end, bc, alen);
	return 0;
}

/*
 * fix addresspool
 */
static int
rcf_fix_addresspool(struct rcf_addresspool **dst0)
{
	struct rcf_addresspool	*new_head;
	struct rcf_addresspool	**new_tail;
	struct rcf_addresspool	*pool;
	struct cf_list  *n;
	struct cf_list	*range;
	rc_vchar_t	*start_str = 0;
	rc_vchar_t	*end_str = 0;
	int	start_af;
	int	end_af;
	struct rcf_address_pool_item	*r = NULL;

	new_head = 0;
	new_tail = &new_head;
	pool = NULL;

	for (n = cf_lists->cf_addresspool_head; n; n = n->nexts) {
		pool = rc_calloc(1, sizeof(struct rcf_addresspool));
		if (!pool) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			     "no memory at %d in %s\n", n->lineno, n->file);
			goto err;
		}
		if (rcf_fix_string(n, &pool->index))
			goto err;

		LIST_INIT(&pool->pool_list);

		for (range = n->nextp; range; range = range->nextp) {
			if (rcf_fix_string(range, &start_str))
				goto err;
			if (range->nexts) {
				if (rcf_fix_string(range->nexts, &end_str))
					goto err;
			}

			r = rc_addrpool_item_new();
			if (! r)
				goto err;

			if (range->nexts == NULL) {
				/* CIDR form: "addr/prefix" expands to a
				 * usable host range (network and broadcast
				 * addresses omitted). */
				if (addrpool_cidr_expand(
				    rc_vmem2str(start_str),
				    &start_af, r->start, r->end) != 0)
					goto err;
			} else {
				if (str2addr(start_str, &start_af, r->start) ||
				    str2addr(end_str, &end_af, r->end))
					goto err;
				if (start_af != end_af) {
					plog(PLOG_CRITICAL, PLOGLOC, NULL,
					     "range start and end are incompatible, line %d in %s\n",
					     n->lineno, n->file);
					goto err;
				}
			}
			r->af = start_af;
			/* Reject a reversed (start > end) range explicitly rather
			 * than silently producing an empty-but-confusing pool. */
			if (memcmp(r->start, r->end,
			    (start_af == AF_INET6) ? sizeof(struct in6_addr) :
			    (start_af == AF_INET) ? sizeof(struct in_addr) : 0) > 0) {
				plog(PLOG_CRITICAL, PLOGLOC, NULL,
				     "addresspool range start is after end, line %d in %s\n",
				     n->lineno, n->file);
				goto err;
			}
			/* Reject overlapping same-family ranges within one
			 * addresspool: every lease in a pool is checked only
			 * against its own item, so two overlapping ranges in the
			 * same allocation domain could otherwise mint a duplicate
			 * address (AP-05). */
			{
				struct rcf_address_pool_item *o;
				for (o = LIST_FIRST(&pool->pool_list); o;
				     o = LIST_NEXT(o, link)) {
					if (o->af != r->af)
						continue;
					if (memcmp(r->start, o->end,
					    (r->af == AF_INET6) ? sizeof(struct in6_addr) :
					    (r->af == AF_INET) ? sizeof(struct in_addr) : 0) <= 0 &&
					    memcmp(o->start, r->end,
					    (o->af == AF_INET6) ? sizeof(struct in6_addr) :
					    (o->af == AF_INET) ? sizeof(struct in_addr) : 0) <= 0) {
						plog(PLOG_CRITICAL, PLOGLOC, NULL,
						     "addresspool ranges overlap, line %d in %s\n",
						     n->lineno, n->file);
						goto err;
					}
				}
			}
			LIST_INSERT_HEAD(&pool->pool_list, r, link);
			r = NULL;	/* now owned by pool->pool_list */

			rc_vfree(start_str);
			rc_vfree(end_str);
			start_str = end_str = 0;
		}

		*new_tail = pool;
		new_tail = &pool->next;
		pool = NULL;	/* now owned by new_head */
	}

	*dst0 = new_head;
	return 0;

 err:
	/* release everything built so far: the unlinked range item, the
	 * pool being filled (its index and linked ranges) and every pool
	 * already chained on new_head; *dst0 is left untouched. */
	if (start_str)
		rc_vfree(start_str);
	if (end_str)
		rc_vfree(end_str);
	if (r)
		rc_free(r);
	if (pool) {
		pool->next = NULL;
		rcf_clean_addresspool_list(pool);
	}
	rcf_clean_addresspool_list(new_head);
	return -1;
}

static void
rcf_clean_addresspool_list(struct rcf_addresspool *head)
{
	struct rcf_addresspool	*i;
	struct rcf_addresspool	*next;
	struct rcf_address_pool_item *r, *rnext;

	for (i = head; i != NULL; i = next) {
		next = i->next;

		/* each pool_list entry is one configured address range */
		for (r = LIST_FIRST(&i->pool_list); r != NULL; r = rnext) {
			rnext = LIST_NEXT(r, link);
			rc_addrpool_release_all(&r->lease_list);
			rc_free(r);
		}
		LIST_INIT(&i->pool_list);

		if (i->index)
			rc_vfree(i->index);
		rc_free(i);
	}
}


/*
 * fix default definitions
 */
static int
rcf_fix_default(struct rcf_default **dst)
{
	struct rcf_default *new;
	struct rcf_remote *r_new, *rp;
	struct rcf_ipsec *i_new, *ip;
	struct cf_list *n, *m;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL, "no memory\n");
		return -1;
	}
	r_new = NULL;
	i_new = NULL;

	for (n = cf_lists->cf_default_head; n; n = n->nexts) {
		switch (n->d.dir) {
		case CFD_REMOTE:
			if (new->remote) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "default remote already exists "
				    "at %d in %s\n", n->lineno, n->file);
				goto err;
			}
			if ((r_new = rc_calloc(1, sizeof(*r_new))) == NULL) {
				plog(PLOG_CRITICAL, PLOGLOC, NULL,
				    "no memory at %d in %s\n",
				    n->lineno, n->file);
				goto err;
			}
			for (m = n->nextp; m; m = m->nexts)
				RCF_CALL_TDF(m, r_new);
			for (rp = new->remote; rp && rp->next; rp = rp->next)
				;
			if (rp)
				rp->next = r_new;
			else
				new->remote = r_new;
			r_new = NULL;
			break;
		case CFD_POLICY:
			if (new->policy) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "default policy already exists "
				    "at %d in %s\n", n->lineno, n->file);
				goto err;
			}
			if ((new->policy = rc_calloc(1, sizeof(*new->policy))) == NULL) {
				plog(PLOG_CRITICAL, PLOGLOC, NULL,
				    "no memory at %d in %s\n",
				    n->lineno, n->file);
				goto err;
			}
			for (m = n->nextp; m; m = m->nexts)
				RCF_CALL_TDF(m, new->policy);
			break;
		case CFD_IPSEC:
			if (new->ipsec) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "default ipsec already exists "
				    "at %d in %s\n", n->lineno, n->file);
				goto err;
			}
			if ((i_new = rc_calloc(1, sizeof(*i_new))) == NULL) {
				plog(PLOG_CRITICAL, PLOGLOC, NULL,
				    "no memory at %d in %s\n",
				    n->lineno, n->file);
				goto err;
			}
			for (m = n->nextp; m; m = m->nexts)
				RCF_CALL_TDF(m, i_new);
			for (ip = new->ipsec; ip && ip->next; ip = ip->next)
				;
			if (ip)
				ip->next = i_new;
			else
				new->ipsec = i_new;
			i_new = NULL;
			break;
		case CFD_SA:
			if (new->sa) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "error default sa already exists "
				    "at %d in %s\n", n->lineno, n->file);
				goto err;
			}
			if ((new->sa = rc_calloc(1, sizeof(*new->sa))) == NULL) {
				plog(PLOG_CRITICAL, PLOGLOC, NULL,
				    "no memory at %d in %s\n",
				    n->lineno, n->file);
				goto err;
			}
			for (m = n->nextp; m; m = m->nexts)
				RCF_CALL_TDF(m, new->sa);
			break;
		default:
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "unknown directive %d at %d in %s\n",
			    n->d.dir, n->lineno, n->file);
			goto err;
		}
	}
	*dst = new;

	return 0;

    err:
	rcf_clean_remote(r_new);
	rcf_clean_remote_list(new->remote);
	rcf_clean_policy(new->policy);
	rcf_clean_ipsec(i_new);
	rcf_clean_ipsec_list(new->ipsec);
	rcf_clean_sa(new->sa);
	rc_free(new);

	return -1;
}

static void
rcf_clean_default_list(struct rcf_default *head)
{
	if (!head)
		return;
	rcf_clean_remote_list(head->remote);
	rcf_clean_ipsec_list(head->ipsec);
	rc_free(head);
	return;
}


static void
rcf_clean_kmp(struct rcf_kmp *n)
{
	int i;

	if (!n)
		return;
	rcf_clean_log(n->plog);
	rcf_clean_addrlist(n->peers_ipaddr);
	rcf_clean_addrlist(n->natd_public_address);
	rcf_clean_idlist(n->my_id);
	rcf_clean_idlist(n->peers_id);
	rcf_clean_alglist(n->kmp_enc_alg);
	rcf_clean_alglist(n->kmp_hash_alg);
	rcf_clean_alglist(n->kmp_prf_alg);
	rcf_clean_alglist(n->kmp_dh_group);
	rcf_clean_alglist(n->kmp_auth_method);
	rcf_clean_alglist(n->addke_offer);
	rcf_clean_idlist(n->multi_auth_second_id);
	rc_vfree(n->my_gssapi_id);
	rcf_clean_pklist(n->my_pubkey);
	rcf_clean_pklist(n->peers_pubkey);
	rc_vfree(n->pre_shared_key);
	rc_vfree(n->redirect_to);
	rc_vfree(n->ca_file);
	rc_vfree(n->accept_dns_domain);
	rc_vfree(n->my_principal);
	rc_vfree(n->peers_principal);
	rc_vfree(n->addresspool);
	rc_vfree(n->ppk_id);
	rc_vfree(n->radius_server);
	rc_vfree(n->radius_secret_file);
	rc_vfree(n->session_resume_ticket_key);
	rc_vfree(n->dns_domain);
	rc_vfree(n->dnssec_ta);
	/*
	 * HERMES_KMP_HOOK_SCRIPT_OWNERSHIP HS-02 + copy-audit 2026-11-28:
	 * these owned members were never released (every remote copy and
	 * every config reload leaked them).
	 */
	rcf_clean_addrlist(n->cfg_dns);
	rcf_clean_addrlist(n->cfg_dhcp);
	rcf_clean_addrlist(n->cfg_nbns);
	rcf_clean_addrlist(n->cfg_mip6prefix);
	rc_vfree(n->application_version);
	for (i = 0; i < SCRIPT_NUM; ++i)
		rc_free(n->script[i]);
	rc_free(n);
}

static struct rcf_kmp *
rcf_deepcopy_kmp(struct rcf_kmp *src)
{
	int i;
	struct rcf_kmp *new;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
    err:
		plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
		rcf_clean_kmp(new);
		return 0;
	}
	new->kmp_proto = src->kmp_proto;
	new->passive = src->passive;
	new->use_coa = src->use_coa;
	new->verify_id = src->verify_id;
	new->verify_pubkey = src->verify_pubkey;
	new->send_cert = src->send_cert;
	new->send_cert_req = src->send_cert_req;
	new->nonce_size = src->nonce_size;
	new->initial_contact = src->initial_contact;
	new->support_proxy = src->support_proxy;
	new->selector_check = src->selector_check;
	new->proposal_check = src->proposal_check;
	new->random_pad_content = src->random_pad_content;
	new->random_padlen = src->random_padlen;
	new->max_padlen = src->max_padlen;
	new->max_retry_to_send = src->max_retry_to_send;
	new->interval_to_send = src->interval_to_send;
	new->times_per_send = src->times_per_send;
	new->kmp_sa_lifetime_time = src->kmp_sa_lifetime_time;
	new->kmp_sa_lifetime_byte = src->kmp_sa_lifetime_byte;
	new->kmp_sa_nego_time_limit = src->kmp_sa_nego_time_limit;
	new->kmp_sa_grace_period = src->kmp_sa_grace_period;
	new->ipsec_sa_nego_time_limit = src->ipsec_sa_nego_time_limit;
	new->exchange_mode = src->exchange_mode;
	new->cookie_required = src->cookie_required;
	new->send_peers_id = src->send_peers_id;
	new->nat_traversal = src->nat_traversal;
	new->natk_interval = src->natk_interval;
	new->need_pfs = src->need_pfs;
	DEEPCOPY_LOG(src->plog, new->plog);
	DEEPCOPY_VDUP(src->my_gssapi_id, new->my_gssapi_id);
	DEEPCOPY_VDUP(src->my_principal, new->my_principal);
	DEEPCOPY_VDUP(src->peers_principal, new->peers_principal);
	DEEPCOPY_VDUP(src->pre_shared_key, new->pre_shared_key);
	DEEPCOPY_VDUP(src->redirect_to, new->redirect_to);
	/* scalar cfg flags: cert_validate (X.509-from-wire) must survive
	 * rcf_deepcopy_remote -> rcf_deepcopy_kmp or it silently reverts to
	 * the default OFF and the wire chain is never validated. */
	new->cert_validate = src->cert_validate;
	DEEPCOPY_VDUP(src->ca_file, new->ca_file);
	new->legacy_split_netmask = src->legacy_split_netmask;
	new->multiple_auth = src->multiple_auth;
	new->auth_lifetime = src->auth_lifetime;
	new->honor_auth_lifetime = src->honor_auth_lifetime;
	new->ikeauth_child_dh = src->ikeauth_child_dh;
	new->mobike_initiate = src->mobike_initiate;
	new->cert_intermediates = src->cert_intermediates;
	DEEPCOPY_VDUP(src->accept_dns_domain, new->accept_dns_domain);
	new->redirect_period = src->redirect_period;
	new->redirect_max = src->redirect_max;
	new->accept_redirect = src->accept_redirect;
	new->cert_cn_fallback = src->cert_cn_fallback;
	new->allow_wildcard_cert = src->allow_wildcard_cert;
	new->cert_trust_system = src->cert_trust_system;
	DEEPCOPY_PKLIST(src->my_pubkey, new->my_pubkey);
	DEEPCOPY_PKLIST(src->peers_pubkey, new->peers_pubkey);
	DEEPCOPY_ADDRLIST(src->peers_ipaddr, new->peers_ipaddr);
	DEEPCOPY_ADDRLIST(src->natd_public_address, new->natd_public_address);
	DEEPCOPY_IDLIST(src->my_id, new->my_id);
	DEEPCOPY_IDLIST(src->peers_id, new->peers_id);
	DEEPCOPY_ALGLIST(src->kmp_enc_alg, new->kmp_enc_alg);
	DEEPCOPY_ALGLIST(src->kmp_hash_alg, new->kmp_hash_alg);
	DEEPCOPY_ALGLIST(src->kmp_prf_alg, new->kmp_prf_alg);
	DEEPCOPY_ALGLIST(src->kmp_dh_group, new->kmp_dh_group);
	DEEPCOPY_ALGLIST(src->kmp_auth_method, new->kmp_auth_method);
	DEEPCOPY_ALGLIST(src->addke_offer, new->addke_offer);
	new->addke_required = src->addke_required;
	new->parent_child_strength = src->parent_child_strength;
	new->addke_unrequested = src->addke_unrequested;
	new->allow_nsa_deprecated = src->allow_nsa_deprecated;
	new->allow_rfc_deprecated = src->allow_rfc_deprecated;
	new->natt_follow_mapping = src->natt_follow_mapping;
	new->tcp_encap = src->tcp_encap;
	new->esp_tcp_encap = src->esp_tcp_encap;
	new->offer_intermediate = src->offer_intermediate;
	new->offer_sig_hash_algorithms = src->offer_sig_hash_algorithms;
	new->sig_hash_rsa_pss = src->sig_hash_rsa_pss;
	new->use_ppk = src->use_ppk;
	new->childless = src->childless;
	new->require_config = src->require_config;
	new->ppk_mandatory = src->ppk_mandatory;
	DEEPCOPY_VDUP(src->ppk_id, new->ppk_id);
	DEEPCOPY_VDUP(src->radius_server, new->radius_server);
	DEEPCOPY_VDUP(src->radius_secret_file, new->radius_secret_file);
	new->radius_port = src->radius_port;
	new->use_session_resumption = src->use_session_resumption;
	DEEPCOPY_VDUP(src->session_resume_ticket_key, new->session_resume_ticket_key);
	new->session_resume_ticket_lifetime = src->session_resume_ticket_lifetime;
	DEEPCOPY_VDUP(src->addresspool, new->addresspool);
	new->config_request = src->config_request;
	DEEPCOPY_ADDRLIST(src->cfg_dns, new->cfg_dns);
	DEEPCOPY_ADDRLIST(src->cfg_nbns, new->cfg_nbns);
	DEEPCOPY_IDLIST(src->multi_auth_second_id, new->multi_auth_second_id);
	DEEPCOPY_ADDRLIST(src->cfg_dhcp, new->cfg_dhcp);
	DEEPCOPY_VDUP(src->application_version, new->application_version);
	DEEPCOPY_VDUP(src->dns_domain, new->dns_domain);
	DEEPCOPY_VDUP(src->dnssec_ta, new->dnssec_ta);
	new->dpd = src->dpd;
	new->dpd_interval = src->dpd_interval;
	new->dpd_retry = src->dpd_retry;
	new->dpd_maxfails = src->dpd_maxfails;
	/*
	 * copy-audit 2026-11-28 (HERMES_IKE_MOBILITY Q3, POLICY_COPY_ROLLBACK
	 * PC-01): these configured members were silently dropped by every
	 * rcf_get_remote*() copy, so consumers saw the defaults instead.
	 */
	new->peers_kmp_port = src->peers_kmp_port;
	new->mobility_role = src->mobility_role;
	DEEPCOPY_ADDRLIST(src->cfg_mip6prefix, new->cfg_mip6prefix);
	/* HS-01: a failed hook copy must fail the copy, not drop the hook */
	for (i = 0; i < SCRIPT_NUM; ++i) {
		if (src->script[i] == NULL)
			continue;
		if ((new->script[i] = rc_strdup(src->script[i])) == NULL)
			goto err;
	}

	return new;
}

static void
rcf_clean_log(struct rc_log *n)
{
	if (!n)
		return;
	rc_vfree(n->logfile);
	rc_free(n);
}

static struct rc_log *
rcf_deepcopy_log(struct rc_log *src)
{
	struct rc_log *new;

	if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
    err:
		plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
		rcf_clean_log(new);
		return 0;
	}
	new->logmode = src->logmode;
	DEEPCOPY_VDUP(src->logfile, new->logfile);

	return new;
}

/*
 * if you want to allow a single type, set a corresponded rc_type to "fixed".
 * otherwise it must be set to zero.
 * "fixed" can be set:
 *   RCT_ADDR_INET
 *   RCT_ADDR_FQDN
 *   RCT_ADDR_MACRO
 *   RCT_ADDR_FILE
 *   mixed them
 * for example, in case of RCT_ADDR_FQDN, it allows the strings as a string
 * like FQDN.
 */
static int
rcf_fix_addrlist(struct cf_list *head, struct rc_addrlist **dst,
    int default_port, int fixed)
{
	struct rc_addrlist *new_head = 0, *new = 0, **lastap;
	struct cf_list *n, *m;
	struct rc_addrlist *al = 0;
	char port[10];
	int nport;
	int error;

	if (!head) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "null pointer was passed.\n");
		return -1;
	}
	if (*dst) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "address list already defined "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	lastap = &new_head;
	for (n = head; n; n = n->nexts) {
		if (n->type == CFT_STRING) {
			/* get the port */
			m = n->nextp;
			if (!m) {
				snprintf(port, sizeof(port), "%d",
				    default_port);
				nport = default_port;
			} else if (m->type == CFT_STRING) {
				if ((nport = rcs_getport(m->d.str)) == -1) {
					plog(PLOG_INTERR, PLOGLOC, NULL,
					    "invalid port number %s "
					    "at %d in %s\n",
					    m->d.str, m->lineno, m->file);
					goto err;
				}
				snprintf(port, sizeof(port), "%d", nport);
			} else {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "invalid port definition "
				    "at %d in %s\n", m->lineno, m->file);
				goto err;
			}
			error = rcs_getaddrlist(n->d.str, port, RCT_ADDR_FQDN, &al);
			if (error) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "%s at %d in %s\n",
				    gai_strerror(error), n->lineno, n->file);
				goto err;
			}
			if (al->next) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "addrlist returned multiple entries "
				    "at %d in %s\n", n->lineno, n->file);
				rcs_free_addrlist(al);	/* was leaked */
				goto err;
			}
			new = al;
		} else if (n->type == CFT_VALUE && n->d.val == RCT_ADDR_FILE) {
			if (fixed && !(fixed & RCT_ADDR_FILE)) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "file does not allowed to use "
				    "at %d in %s\n", n->lineno, n->file);
				goto err;
			}
			if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
				plog(PLOG_INTERR, PLOGLOC, NULL,
				    "no memory "
				    "at %d in %s\n", n->lineno, n->file);
				goto err;
			}
			/* typed before the payload so the err path's
			 * rcf_clean_addrlist() frees this node (DC-02) */
			new->type = RCT_ADDR_FILE;
			if (rcf_fix_string(n->nextp, &new->a.vstr))
				goto err;
		} else {
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "unexpected cftype %s at %d in %s\n",
			    rct2str(n->type), n->lineno, n->file);
			goto err;
		}
		*lastap = new;
		lastap = &new->next;
		/*
		 * Review pass 2026-11-28 (found by cfcopy_test): "new" is now
		 * owned by new_head.  Leaving it set made any error on a LATER
		 * element (bad port, unresolvable name, multi-entry name, OOM)
		 * free(new) and then free it again via new_head: a double free
		 * reachable from an ordinary config typo on reload.
		 */
		new = 0;
	}
	*dst = new_head;

	return 0;

    err:
	if (new)
		rcf_clean_addrlist(new);	/* unlinked node + payload */
	rcf_clean_addrlist(new_head);

	return -1;
}

static void
rcf_clean_addrlist(struct rc_addrlist *head)
{
	rcs_free_addrlist(head);
}

static struct rc_addrlist *
rcf_deepcopy_addrlist(struct rc_addrlist *src)
{
	struct rc_addrlist *new_head = 0, *new = 0, **tailp, *n;

	/*
	 * HERMES_CONFIG_ADDRLIST_COPY DC-01..03: append through a tail
	 * pointer (linear, not a rescan per node), and on any failure
	 * release both the unlinked node and the completed prefix.
	 */
	tailp = &new_head;
	for (n = src; n; n = n->next) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL)
			goto nomem;
		new->type = n->type;
		new->port = n->port;
		new->prefixlen = n->prefixlen;
		switch (n->type) {
		case RCT_ADDR_INET:
			if ((new->a.ipaddr = rcs_sadup(n->a.ipaddr)) == 0)
				goto nomem;
			break;
		case RCT_ADDR_FQDN:
		case RCT_ADDR_MACRO:
		case RCT_ADDR_FILE:
			if ((new->a.vstr = rc_vdup(n->a.vstr)) == 0)
				goto nomem;
			break;
		default:
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "error unknown address type %s in a addrlist\n",
			    rct2str(n->type));
			/*
			 * DC-02: rcs_free_addrlist() returns early for an
			 * unknown type without freeing the node; this node
			 * has no payload yet, so release it directly.
			 */
			rc_free(new);
			new = 0;
			goto fail;
		}
		*tailp = new;
		tailp = &new->next;
		new = 0;
	}
	return new_head;

    nomem:
	plog(PLOG_INTERR, PLOGLOC, NULL, "no memory \n");
	rcf_clean_addrlist(new);
    fail:
	rcf_clean_addrlist(new_head);
	return 0;
}

static int
rcf_fix_idlist(struct cf_list *head, struct rc_idlist **dst)
{
	struct rc_idlist *new_head = 0, *new, *p;
	struct cf_list *n, *m;

	if (!head) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "null pointer was passed\n");
		return -1;
	}
	if (*dst) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "identity list already defined "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	for (n = head; n; n = n->nexts) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			    "no memory at %d in %s\n", n->lineno, n->file);
			goto err;
		}
		m = n;
		if (rcf_fix_value(m, &new->idtype))
			goto err;
		m = m->nextp;
		if (rcf_fix_value(m, &new->idqual))
			goto err;
		if (new->idqual != RCT_IDQ_DEFAULT &&
		    new->idtype != RCT_IDT_KEYID)
			plog(PLOG_INTWARN, PLOGLOC, NULL,
			     "ignored not keyid qualifier at %d in %s\n",
			     head->lineno, head->file);
		m = m->nextp;
		if (rcf_fix_string(m, &new->id))
			goto err;
		for (p = new_head; p && p->next; p = p->next)
			;
		if (p)
			p->next = new;
		else
			new_head = new;
	}
	*dst = new_head;

	return 0;

    err:
	rcf_clean_idlist(new);		/* means rcf_clean_id() */
	rcf_clean_idlist(new_head);

	return -1;
}

static void
rcf_clean_idlist(struct rc_idlist *head)
{
	struct rc_idlist *n, *next;

	for (n = head; n; n = next) {
		next = n->next;
		rc_vfree(n->id);
		rc_free(n);
	}
}

static struct rc_idlist *
rcf_deepcopy_idlist(struct rc_idlist *src)
{
	struct rc_idlist *new_head = 0, *new = 0, **tailp, *n;

	/* HERMES_CONFIG_IDENTITY_COPY ID-01/02: see rcf_deepcopy_addrlist */
	tailp = &new_head;
	for (n = src; n; n = n->next) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL)
			goto err;
		new->idtype = n->idtype;
		new->idqual = n->idqual;
		if ((new->id = rc_vdup(n->id)) == 0)
			goto err;
		*tailp = new;
		tailp = &new->next;
		new = 0;
	}
	return new_head;

    err:
	plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
	rcf_clean_idlist(new);
	rcf_clean_idlist(new_head);
	return 0;
}

static int
rcf_fix_alglist(struct cf_list *head, struct rc_alglist **dst)
{
	struct rc_alglist *new_head = 0, *new, *p;
	struct cf_list *n, *m;

	if (!head) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "null pointer was passed\n");
		return -1;
	}
	if (*dst) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "algorithm list already defined "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	for (n = head; n; n = n->nexts) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			    "no memory at %d in %s\n", n->lineno, n->file);
			goto err;
		}
		m = n;
		if (rcf_fix_value(m, &new->algtype))
			goto err;
		m = n->nextp;
		if (m) {
			if (rcf_fix_number(m, &new->keylen))
				goto err;	/* was return -1: leaked new + prefix */
			m = m->nextp;
			if (m) {
				if (rcf_fix_string(m, &new->key))
					goto err;
			}
		}
		/* XXX fixed the key length */
		if (new->keylen == RC_KEYLEN_NONE) {
		}
		/* XXX fixed the key */
		for (p = new_head; p && p->next; p = p->next)
			;
		if (p)
			p->next = new;
		else
			new_head = new;
	}
	*dst = new_head;

	return 0;

    err:
	rcf_clean_alglist(new);		/* means rcf_clean_alg() */
	rcf_clean_alglist(new_head);

	return -1;
}

static struct rc_alglist *
rcf_deepcopy_alglist(struct rc_alglist *src)
{
	struct rc_alglist *new_head = 0, *new = 0, **tailp, *n;

	/* HERMES_CONFIG_ALGORITHM_COPY AL-01/03: see rcf_deepcopy_addrlist */
	tailp = &new_head;
	for (n = src; n; n = n->next) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL)
			goto err;
		new->algtype = n->algtype;
		new->keylen = n->keylen;
		DEEPCOPY_VDUP(n->key, new->key);
		*tailp = new;
		tailp = &new->next;
		new = 0;
	}
	return new_head;

    err:
	plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
	rcf_clean_alglist(new);
	rcf_clean_alglist(new_head);
	return 0;
}

static void
rcf_clean_alglist(struct rc_alglist *head)
{
	struct rc_alglist *n, *next;

	for (n = head; n; n = next) {
		next = n->next;
		rc_vfree(n->key);
		rc_free(n);
	}
}

static int
rcf_fix_pklist(struct cf_list *head, struct rc_pklist **dst, int haspriv)
{
	struct rc_pklist *new_head = 0, *new, *p;
	struct cf_list *n, *m;

	if (!head) {
		plog(PLOG_INTERR, PLOGLOC, NULL, "null pointer was passed\n");
		return -1;
	}
	if (*dst) {
		plog(PLOG_INTWARN, PLOGLOC, NULL,
		    "public key list already defined "
		    "at %d in %s\n", head->lineno, head->file);
		return -1;
	}
	for (n = head; n; n = n->nexts) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL) {
			plog(PLOG_CRITICAL, PLOGLOC, NULL,
			    "no memory at %d in %s\n", n->lineno, n->file);
			goto err;
		}
		m = n;
		if (rcf_fix_value(m, &new->ftype))
			goto err;
		m = m->nextp;
		if (rcf_fix_string(m, &new->pubkey))
			goto err;
		if (haspriv) {
			m = m->nextp;
			if (rcf_fix_string(m, &new->privkey))
				goto err;
		}
		for (p = new_head; p && p->next; p = p->next)
			;
		if (p)
			p->next = new;
		else
			new_head = new;
	}
	*dst = new_head;

	return 0;

    err:
	rcf_clean_pklist(new);		/* means rcf_clean_pk() */
	rcf_clean_pklist(new_head);

	return -1;
}

static void
rcf_clean_pklist(struct rc_pklist *head)
{
	struct rc_pklist *n, *next;

	for (n = head; n; n = next) {
		next = n->next;
		rc_vfree(n->pubkey);
		if (n->privkey)
			rc_vfree(n->privkey);
		rc_free(n);
	}
}

static struct rc_pklist *
rcf_deepcopy_pklist(struct rc_pklist *src)
{
	struct rc_pklist *new_head = 0, *new = 0, **tailp, *n;

	/* HERMES_CONFIG_PUBLIC_KEY_COPY PK-01/03: see rcf_deepcopy_addrlist */
	tailp = &new_head;
	for (n = src; n; n = n->next) {
		if ((new = rc_calloc(1, sizeof(*new))) == NULL)
			goto err;
		new->ftype = n->ftype;
		if ((new->pubkey = rc_vdup(n->pubkey)) == 0)
			goto err;
		if (n->privkey && (new->privkey = rc_vdup(n->privkey)) == 0)
			goto err;
		*tailp = new;
		tailp = &new->next;
		new = 0;
	}
	return new_head;

    err:
	plog(PLOG_INTERR, PLOGLOC, NULL, "no memory\n");
	rcf_clean_pklist(new);
	rcf_clean_pklist(new_head);
	return 0;
}

/*
 * get a '\0' terminated string from a cf_list
 */
static int
rcf_fix_string(struct cf_list *n, rc_vchar_t **dst)
{
	char *str;

	if (rcf_check_cft(n, CFT_STRING))
		return -1;
	switch (rc_strex(n->d.str, &str)) {
	case -1:
		plog(PLOG_CRITICAL, PLOGLOC, NULL,
		    "no memory at %d in %s\n", n->lineno, n->file);
		return -1;
	case -2:
		plog(PLOG_CRITICAL, PLOGLOC, NULL,
		    "format error at %d in %s\n", n->lineno, n->file);
		return -1;
	case -3:
		plog(PLOG_CRITICAL, PLOGLOC, NULL,
		    "the string was not defined "
		    "at %d in %s\n", n->lineno, n->file);
		return -1;
	}
	if (((*dst) = rc_str2vmem(str)) == NULL) {
		plog(PLOG_CRITICAL, PLOGLOC, NULL,
		    "no memory at %d in %s\n", n->lineno, n->file);
		rc_free(str);
		return -1;
	}
	rc_free(str);

	return 0;
}

/* *dst is an owned field (NULL or a live string). A repeated directive
 * replaces it. Do not call this with an uninitialized local. */
static int
rcf_fix_string_replace(struct cf_list *n, rc_vchar_t **dst)
{
	rc_vfree(*dst);
	*dst = NULL;
	return rcf_fix_string(n, dst);
}

/*
 * get a rc_type value from a cf_list
 */
static int
rcf_fix_value(struct cf_list *n, rc_type *value)
{
	if (rcf_check_cft(n, CFT_VALUE))
		return -1;
	*value = n->d.val;

	return 0;
}

/*
 * get a boolean from a cf_list
 */
static int
rcf_fix_boolean(struct cf_list *n, rc_type *boolean)
{
	if (rcf_check_cft(n, CFT_VALUE))
		return -1;
	switch (n->d.val) {
	case RCT_BOOL_ON:
		*boolean = RCT_BOOL_ON;
		break;
	case RCT_BOOL_OFF:
		*boolean = RCT_BOOL_OFF;
		break;
	default:
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "error unknown boolean type %s at %d in %s\n",
		    rct2str(n->d.val), n->lineno, n->file);
		return -1;
	}

	return 0;
}

/*
 * get a number from a cf_list
 */
static int
rcf_fix_number(struct cf_list *n, int *num)
{
	if (rcf_check_cft(n, CFT_NUMBER))
		return -1;
	return rcf_cvt_int(num, n);
}

/*
 * check a directive in a cf_list
 */
static int
rcf_check_cfd(struct cf_list *n, rcf_tdir dir)
{
	if (rcf_check_cft(n, CFT_DIRECTIVE))
		return -1;
	if (n->d.dir != dir) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "cfd %d expected but %d at %d in %s\n",
		    dir, n->d.dir, n->lineno, n->file);
		return -1;
	}
	return 0;
}

/*
 * check a rc_type in a cf_list
 */
static int
rcf_check_cft(struct cf_list *n, rcf_t type)
{
	if (!n) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "null pointer passed in cft checking\n");
		return -1;
	}
	if (n->type != type) {
		plog(PLOG_INTERR, PLOGLOC, NULL,
		    "cft %d expected but %d at %d in %s\n",
		    (int)type, (int)n->type, n->lineno, n->file);
		/* (cft values are rcf_t, not rc_type: rct2str() named an
		 * unrelated algorithm, e.g. "DES-CBC-IV64") */
		return -1;
	}
	return 0;
}

static struct cf_list *
rcf_get_cf_policy(rc_vchar_t *pl_index)
{
	struct cf_list *n;
	rc_vchar_t *idx;

	for (n = cf_lists->cf_policy_head; n; n = n->nexts) {
		if (rcf_fix_string(n, &idx))
			return 0;
		if (rc_vmemcmp(pl_index, idx) == 0) {
			rc_vfree(idx);
			return n;
		}
		rc_vfree(idx);
	}

	return 0;
}

static struct cf_list *
rcf_get_cf_ipsec(rc_vchar_t *ips_index)
{
	struct cf_list *n;
	rc_vchar_t *idx;

	for (n = cf_lists->cf_ipsec_head; n; n = n->nexts) {
		if (rcf_fix_string(n, &idx))
			return 0;
		if (rc_vmemcmp(ips_index, idx) == 0) {
			rc_vfree(idx);
			return n;
		}
		rc_vfree(idx);
	}

	return 0;
}

static struct cf_list *
rcf_get_cf_sa(rc_vchar_t *sa_index)
{
	struct cf_list *n;
	rc_vchar_t *idx;

	for (n = cf_lists->cf_sa_head; n; n = n->nexts) {
		if (rcf_fix_string(n, &idx))
			return 0;
		if (rc_vmemcmp(sa_index, idx) == 0) {
			rc_vfree(idx);
			return n;
		}
		rc_vfree(idx);
	}

	return 0;
}


int
rcf_get_remotebyindex(rc_vchar_t *rm_index, struct rcf_remote **dst)
{
	struct rcf_remote *src = 0, *n;

	for (n = rcf_remote_head; n; n = n->next) {
		if (rc_vmemcmp(rm_index, n->rm_index) == 0) {
			src = n;
			break;
		}
	}
	if (!src)
		return -1;
	if (((*dst) = rcf_deepcopy_remote(src)) == 0)
		return -1;

	return 0;
}

int
rcf_get_remotebyaddr(struct sockaddr *s, rc_type proto, struct rcf_remote **dst)
{
	struct rcf_remote *src = 0, *n;
	struct rc_addrlist *al;
	struct rcf_kmp *kmp = 0;

	for (n = rcf_remote_head; n; n = n->next) {
		switch (proto) {
		case RCT_KMP_IKEV1:
			kmp = n->ikev1;
			break;
		case RCT_KMP_IKEV2:
			kmp = n->ikev2;
			break;
		case RCT_KMP_KINK:
			kmp = n->kink;
			break;
		default:
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "invalid kmp type %s\n", rct2str(proto));
			return -1;
		}
		if (kmp && kmp->peers_ipaddr) {
			for (al = kmp->peers_ipaddr; al != 0; al = al->next) {
				struct rc_addrlist *addrlist;
				switch (al->type) {
				case RCT_ADDR_INET:
					if (rcs_cmpsa_wop(al->a.ipaddr, s) != 0)
						continue;
					src = n;
					goto found;
				case RCT_ADDR_MACRO:
					if (rcs_getaddrlistbymacro(al->a.vstr,
						&addrlist) != 0) {
						plog(PLOG_INTERR, PLOGLOC, 0,
						     "macro %.*s expansion failure\n",
						     (int)al->a.vstr->l,
						     al->a.vstr->s);
						continue;
					}
					if (!rcs_matchaddr(addrlist, s)) {
						rcs_free_addrlist(addrlist);
						continue;
					}
					rcs_free_addrlist(addrlist);
					src = n;
					goto found;
				default:
					continue;
				}
			}
		}
	}
  found:
	if (!src)
		return -1;
	if (((*dst) = rcf_deepcopy_remote(src)) == 0)
		return -1;

	return 0;
}

int
rcf_get_remotebypeersid(rc_type id_type, rc_vchar_t *id_val, rc_type proto,
			int (* cmp)(rc_type, rc_vchar_t *, struct rc_idlist *),
			struct rcf_remote **dst)
{
	struct rcf_remote *src = 0, *n;
	struct rc_idlist *idp;
	struct rcf_kmp *kmp = 0;

	for (n = rcf_remote_head; n; n = n->next) {
		switch (proto) {
		case RCT_KMP_IKEV1:
			kmp = n->ikev1;
			break;
		case RCT_KMP_IKEV2:
			kmp = n->ikev2;
			break;
		case RCT_KMP_KINK:
			kmp = n->kink;
			break;
		default:
			plog(PLOG_INTERR, PLOGLOC, NULL,
			    "invalid kmp type %s\n", rct2str(proto));
			return -1;
		}
		/* a remote without this kmp or without peers_id cannot
		 * match by ID; keep looking at the remotes after it */
		if (!kmp || !kmp->peers_id)
			continue;
		for (idp = kmp->peers_id; idp != 0; idp = idp->next) {
			if (cmp(id_type, id_val, idp) == 0) {
				src = n;
				goto found;
			}
		}
	}
  found:
	if (!src)
		return -1;
	if (((*dst) = rcf_deepcopy_remote(src)) == 0)
		return -1;

	return 0;
}

void
rcf_free_remote(struct rcf_remote *n)
{
	rcf_clean_remote(n);
}

int
rcf_get_selectorlist(struct rcf_selector **dst)
{
	struct rcf_selector *new_head = 0, *new, **tailp, *n;

	tailp = &new_head;
	for (n = rcf_selector_head; n; n = n->next) {
		if ((new = rcf_deepcopy_selector(n)) == 0) {
			/* SCOPY-02: release the whole completed prefix */
			rcf_clean_selector_list(new_head);
			return -1;
		}
		*tailp = new;
		tailp = &new->next;
	}
	*dst = new_head;

	return 0;
}

int
rcf_get_selector(const char *sl_index, struct rcf_selector **dst)
{
	struct rcf_selector *src = 0, *n;
	rc_vchar_t *vsl_index = 0;

	if (!sl_index) {
		goto err;
	}

	if ((vsl_index = rc_str2vmem(sl_index)) == 0) {
		goto err;
	}

	for (n = rcf_selector_head; n; n = n->next) {
		if (rc_vmemcmp(n->sl_index, vsl_index) == 0) {
			src = n;
			break;
		}
	}
	if (!src) {
		goto err;
	}
	if (((*dst) = rcf_deepcopy_selector(src)) == 0) {
		goto err;
	}

	rc_vfree(vsl_index);
	return 0;
err:
	if (vsl_index)
		rc_vfree(vsl_index);
	return -1;
}

/* return first matched rcf_selector which src/dst are reversed in the list
   with the same remote index */
int
rcf_get_rvrs_selector(struct rcf_selector *sl, struct rcf_selector **rsl)
{
	struct rcf_selector *src = 0, *n;
	const rc_vchar_t *rm_index1;

	if (!sl || !sl->pl || !rsl)
		return -1;	/* checked before the first dereference */
	rm_index1 = sl->pl->rm_index;

	for (n = rcf_selector_head; n; n = n->next) {
		const rc_vchar_t *rm_index2;

		if (n == sl || n->pl == NULL)
			continue;
		if (n->direction == sl->direction)
			continue;
		rm_index2 = n->pl->rm_index;
		if (rc_vmemcmp(rm_index1, rm_index2))
			continue;
		if (rcs_addrlist_cmp(sl->src, n->dst) == 0 &&
		    rcs_addrlist_cmp(sl->dst, n->src) == 0) {
			src = n;
			break;
		}
	}
	if (!src)
		return -1;
	if (((*rsl) = rcf_deepcopy_selector(src)) == 0)
		return -1;

	return 0;
}

void
rcf_free_selector(struct rcf_selector *n)
{
	rcf_clean_selector(n);
}

int
rcf_get_resolvers(struct rc_addrlist **dst)
{
	if (((*dst) = rcf_deepcopy_addrlist(rcf_resolver_head->nameserver))
	    == 0)
		return -1;

	return 0;
}

int
rcf_get_dns_queries(struct rc_addrlist **dst)
{
	if (((*dst) = rcf_deepcopy_addrlist(rcf_resolver_head->dns_query))
	    == 0)
		return -1;

	return 0;
}

int
rcf_spmd_resolver(void)
{
	if (!rcf_resolver_head)
		return 0;
	return rcf_resolver_head->resolver_enable;
}

int
rcf_get_spmd_interfaces(struct rc_addrlist **dst)
{
	if (((*dst) = rcf_deepcopy_addrlist(rcf_interface_head->spmd)) == 0)
		return -1;

	return 0;
}

int
rcf_get_spmd_if_passwd(rc_vchar_t **dst)
{
	rc_vchar_t *vpasswd;

	if (!rcf_interface_head->spmd_if_passwd)
		return -1;

	{
		const char *pp = rc_vmem2str(rcf_interface_head->spmd_if_passwd);
		/* rc_safefile() (via rcf_readfile) fopen()s the path; a NULL
		 * scratch path is undefined, so fail early (UB, RB-03). */
		if (pp == NULL)
			return -1;
		vpasswd = rcf_readfile(pp, PLOGLOC, 1);
	}
	if (vpasswd == 0)
		return -1;
	else
		*dst = vpasswd;

	return 0;
}


/*
 * Copy the content from a file 'path' to an allocated buffer and return it.
 * The caller must rc_vfree() the returned value.
 */
rc_vchar_t *
rcf_readfile(const char *path, const char *errloc, int secret)
{
	FILE *fp;
	rc_vchar_t	*buf;
	size_t pos, num;
	int err;

	if ((err = rc_safefile(path, secret)) != 0) {
		plog(PLOG_INTERR, errloc, NULL,
		    "%s: %s\n", path, rc_safefile_strerror(err));
		return NULL;
	}

	if ((fp = fopen(path, "r")) == NULL) {
		plog(PLOG_INTERR, errloc, NULL,
		    "failed opening file %s: %s\n", path, strerror(errno));
		return NULL;
	}

	buf = NULL;
	pos = 0;
	do {
		if ((buf = rc_vreallocf(buf, pos + BUFSIZ)) == NULL)
			goto fail_nomem;
		num = fread(buf->u + pos, 1, BUFSIZ, fp);
		pos += num;
	} while (num == BUFSIZ);
	if (ferror(fp)) {
		plog(PLOG_INTERR, errloc, NULL,
		    "failed reading file %s: %s\n", path, strerror(errno));
		goto fail;
	}
	if (rc_vreallocf(buf, pos) == NULL)
		goto fail_nomem;
	plog(PLOG_DEBUG, errloc, NULL, "read %d bytes\n", (int)buf->l);
end:
	fclose(fp);
	return buf;

fail:
	rc_vfree(buf);
	buf = NULL;
	goto end;

fail_nomem:
	plog(PLOG_INTERR, errloc, NULL, "failed allocating memory\n");
	buf = NULL;
	goto end;
}
