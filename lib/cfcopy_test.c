/* $Id$ */
/*
 * cfcopy_test.c -- regression tests for the lib/cfsetup.c configuration
 * deep-copy and destructor paths (Hermes review pass 2026-11-28).
 *
 *   copy     rcf_get_remotebyindex() returns every configured kmp member,
 *            incl. mobility_role, peers_kmp_port and the MIP6 home prefix
 *            (copy audit; HERMES_IKE_MOBILITY_CONFIG Q3, POLICY_COPY_ROLLBACK
 *            PC-01), the hook scripts (HS-01) and multi-node lists.
 *   oom      every single-allocation failure inside rcf_get_remotebyindex()
 *            and rcf_get_selectorlist() fails the call and leaves exactly
 *            the allocations that existed before it (DC-01/02, ID-01,
 *            AL-01, PK-01, SCOPY-02, HS-01); every success is released by
 *            rcf_free_remote()/rcf_free_selector() without residue
 *            (HS-02, SCOPY-01, cfg_dns/dhcp/nbns/mip6/application_version).
 *   script   a repeated hook event keeps last-wins semantics and releases
 *            the replaced string (HP-01).
 *   reject   a config rejected for two ESP SAs in one ipsec, or failing
 *            mid-parse on injected OOM, leaks nothing (IPC-01/02, SA-01,
 *            rcf_fix_alglist keylen path).
 *
 * Leak accounting: malloc/calloc/realloc/strdup/free are wrapped
 * (--wrap) and every live block is tracked, so the test is strict without
 * a sanitizer; the ASan lane adds LeakSanitizer on top.  Fixtures are
 * written to a private mkdtemp() directory; nothing live is read.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <netdb.h>
#include <sys/socket.h>

#include "racoon.h"
#include "script.h"

/* ---------------- allocation tracking + fault injection ---------------- */
extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);
extern void __real_free(void *);

#define TRK_SLOTS 65536
static void *g_live[TRK_SLOTS];
static void *g_live_ra[TRK_SLOTS];	/* allocation call site (debug) */
static void *g_ra;
static long g_nlive = 0;
static long g_count = 0;	/* allocations since arm */
static long g_fail_at = 0;	/* fail the Nth allocation after arm (1-based) */
static int g_track = 0;

static unsigned trk_hash(void *p)
{
	unsigned long v = (unsigned long)p;
	return (unsigned)((v >> 4) ^ (v >> 20)) & (TRK_SLOTS - 1);
}
static void trk_add(void *p)
{
	unsigned h;
	if (!p || !g_track) return;
	for (h = trk_hash(p); g_live[h]; h = (h + 1) & (TRK_SLOTS - 1))
		;
	g_live[h] = p;
	g_live_ra[h] = g_ra;
	g_nlive++;
}
static void trk_del(void *p)
{
	unsigned h, j, k;
	if (!p) return;
	for (h = trk_hash(p); g_live[h]; h = (h + 1) & (TRK_SLOTS - 1)) {
		if (g_live[h] != p) continue;
		/* backward-shift deletion keeps probe chains intact */
		g_live[h] = NULL; g_nlive--;
		for (j = (h + 1) & (TRK_SLOTS - 1); g_live[j];
		     j = (j + 1) & (TRK_SLOTS - 1)) {
			k = trk_hash(g_live[j]);
			if ((j > h && (k <= h || k > j)) ||
			    (j < h && (k <= h && k > j))) {
				g_live[h] = g_live[j]; g_live_ra[h] = g_live_ra[j];
				g_live[j] = NULL; h = j;
			}
		}
		return;
	}
}
static int inject(void)
{
	if (!g_fail_at) return 0;
	if (++g_count == g_fail_at) return 1;
	return 0;
}
void *__wrap_malloc(size_t sz)
{
	void *p;
	if (inject()) return NULL;
	if (!g_ra) g_ra = __builtin_return_address(0);
	p = __real_malloc(sz); trk_add(p); g_ra = NULL; return p;
}
void *__wrap_calloc(size_t n, size_t sz)
{
	void *p;
	if (inject()) return NULL;
	g_ra = __builtin_return_address(0);
	p = __real_calloc(n, sz); trk_add(p); g_ra = NULL; return p;
}
void *__wrap_realloc(void *o, size_t sz)
{
	void *p;
	if (inject()) return NULL;
	p = __real_realloc(o, sz);
	if (p) { trk_del(o); trk_add(p); }
	return p;
}
char *__wrap_strdup(const char *s)
{
	size_t l = strlen(s) + 1;
	char *p;
	g_ra = __builtin_return_address(0);
	p = __wrap_malloc(l);
	if (p) memcpy(p, s, l);
	return p;
}
/*
 * The flex/yacc front end treats OOM as fatal (YY_FATAL_ERROR exits), so
 * the rcf_read sweep injects only into the rcf_fix_*() stage that runs
 * after rcf_parse() returns: parse with injection suspended.
 */
extern int __real_rcf_parse(const char *);
int __wrap_rcf_parse(const char *file)
{
	long save = g_fail_at;
	int rc;

	g_fail_at = 0;
	rc = __real_rcf_parse(file);
	g_fail_at = save;
	return rc;
}

void __wrap_free(void *p)
{
	trk_del(p);
	__real_free(p);
}

/*
 * The rbuf variable-buffer ring frees and reallocates a slot on every
 * rc_vmem2str()/log call, so its population drifts by design.  Re-fill
 * every slot with a fresh 1-byte buffer (injection disarmed) before each
 * snapshot so the ring always contributes the same number of blocks.
 */
#define RING_VNUM 4
static long live_now(void)
{
	int i;
	for (i = 0; i < RING_VNUM; i++)
		(void)rbuf_getvb(1);
	return g_nlive;
}

/* ---------------- harness ---------------- */
static int g_failures = 0;
#define CHECK(cond, name) \
	do { if (cond) printf("ok:   %s\n", name); \
	     else { printf("FAIL: %s\n", name); g_failures++; } } while (0)

static char g_dir[] = "/tmp/cfcopy_test.XXXXXX";

static const char *write_conf(const char *name, const char *body)
{
	static char path[256];
	FILE *fp;

	snprintf(path, sizeof(path), "%s/%s", g_dir, name);
	if ((fp = fopen(path, "w")) == NULL) { perror(path); exit(1); }
	fputs(body, fp);
	fclose(fp);
	return path;
}

static const char CONF_OK[] =
"remote cc_rm {\n"
"	acceptable_kmp { ikev2; };\n"
"	ikev2 {\n"
"		passive on;\n"
"		peers_ipaddr { \"192.0.2.1\"; \"192.0.2.2\"; \"2001:db8::3\"; };\n"
"		peers_kmp_port \"4500\";\n"
"		my_id fqdn \"me.example\";\n"
"		peers_id fqdn \"peer.example\";\n"
"		kmp_enc_alg { aes256_cbc; aes128_cbc; };\n"
"		kmp_hash_alg { hmac_sha2_256; hmac_sha2_384; };\n"
"		kmp_dh_group { modp2048; ecp256; };\n"
"		kmp_auth_method { psk; rsasig; };\n"
"		pre_shared_key \"/nonexistent/cc.psk\";\n"
"		mobility_role agent;\n"
"		logmode debug;\n"
"		logfile \"/nonexistent/cc.log\";\n"
"		script { phase1_up \"/bin/first\";\n"
"			 phase1_up \"/bin/up\";\n"
"			 phase2_down \"/bin/down\"; };\n"
"		provide {\n"
"			dns { \"192.0.2.53\"; \"2001:db8::53\"; };\n"
"			dhcp { \"192.0.2.67\"; };\n"
"			nbns { \"192.0.2.137\"; };\n"
"			application_version \"cfcopy\";\n"
"			mip6_home_prefix \"2001:db8:1::/64\";\n"
"		};\n"
"	};\n"
"	selector_index cc_sel;\n"
"};\n"
"selector cc_sel {\n"
"	direction outbound;\n"
"	src \"10.0.0.0/24\";\n"
"	dst \"10.0.1.0/24\";\n"
"	tagged \"cctag\";\n"
"	policy_index cc_pol;\n"
"};\n"
"selector cc_sel2 {\n"
"	direction inbound;\n"
"	src \"10.0.1.0/24\";\n"
"	dst \"10.0.0.0/24\";\n"
"	tagged \"cctag2\";\n"
"	policy_index cc_pol;\n"
"};\n"
"policy cc_pol {\n"
"	action auto_ipsec;\n"
"	remote_index cc_rm;\n"
"	ipsec_mode tunnel;\n"
"	ipsec_index { cc_ips; cc_ips2; cc_ips3; };\n"
"	ipsec_level require;\n"
"	peers_sa_ipaddr \"192.0.2.1\";\n"
"	my_sa_ipaddr \"192.0.2.100\";\n"
"};\n"
"ipsec cc_ips {\n"
"	ipsec_sa_lifetime_time 3600 sec;\n"
"	sa_index cc_esp;\n"
"};\n"
"ipsec cc_ips2 {\n"
"	ipsec_sa_lifetime_time 2 hour;\n"
"	ipsec_sa_lifetime_byte 1 MB;\n"
"	ext_sequence on;\n"
"	sa_index { cc_ah; cc_esp; };\n"
"};\n"
"ipsec cc_ips3 {\n"
"	sa_index cc_ah;\n"
"};\n"
"sa cc_esp {\n"
"	sa_protocol esp;\n"
"	esp_enc_alg { aes256_cbc; aes128_cbc; };\n"
"	esp_auth_alg { hmac_sha2_256; };\n"
"};\n"
"sa cc_ah {\n"
"	sa_protocol ah;\n"
"	ah_auth_alg { hmac_sha2_384; hmac_sha2_256; };\n"
"	spi 4660;\n"
"};\n";

/* IPC-02: two ESP SAs in one ipsec -> "multiple ... defined" rejection */
static const char CONF_DUP_SA[] =
"remote d_rm { acceptable_kmp { ikev2; }; ikev2 { passive on; }; };\n"
"selector d_sel { direction outbound; src \"10.0.0.0/24\";\n"
"	dst \"10.0.1.0/24\"; policy_index d_pol; };\n"
"policy d_pol { action auto_ipsec; remote_index d_rm; ipsec_mode transport;\n"
"	ipsec_index { d_ips; }; ipsec_level require; };\n"
"ipsec d_ips { sa_index { d_esp1; d_esp2; }; };\n"
"sa d_esp1 { sa_protocol esp; esp_enc_alg { aes128_cbc; };\n"
"	esp_auth_alg { hmac_sha2_256; }; };\n"
"sa d_esp2 { sa_protocol esp; esp_enc_alg { aes256_cbc; };\n"
"	esp_auth_alg { hmac_sha2_256; }; };\n";

/* rcf_fix_addrlist: an error on the SECOND element used to double free */
static const char CONF_BAD_2ND_PORT[] =
"remote b_rm { acceptable_kmp { ikev2; }; ikev2 { passive on;\n"
"	peers_ipaddr { \"192.0.2.1\"; \"192.0.2.2\" port \"notaport\"; }; }; };\n";
static const char CONF_BAD_2ND_FILE[] =
"remote b_rm { acceptable_kmp { ikev2; }; ikev2 { passive on;\n"
"	peers_ipaddr { \"192.0.2.1\"; \"192.0.2.2\" port \"99999\"; }; }; };\n";

static int count_addr(struct rc_addrlist *a) { int n = 0; for (; a; a = a->next) n++; return n; }
static int count_alg(struct rc_alglist *a) { int n = 0; for (; a; a = a->next) n++; return n; }

static void free_sel_list(struct rcf_selector *s)
{
	struct rcf_selector *nx;
	for (; s; s = nx) { nx = s->next; rcf_free_selector(s); }
}

static void test_copy(void)
{
	struct rcf_remote *rm = NULL;
	struct rcf_kmp *k;
	rc_vchar_t *idx = rc_str2vmem("cc_rm");
	int rc = rcf_get_remotebyindex(idx, &rm);

	CHECK(rc == 0 && rm && rm->ikev2, "copy: remote cc_rm copied");
	if (rc || !rm || !rm->ikev2) { rc_vfree(idx); return; }
	k = rm->ikev2;
	CHECK(k->mobility_role == RCT_MOB_HA, "copy: mobility_role survives the copy");
	CHECK(k->peers_kmp_port == 4500, "copy: peers_kmp_port survives the copy");
	CHECK(k->cfg_mip6prefix != NULL && count_addr(k->cfg_mip6prefix) == 1,
	    "copy: mip6_home_prefix survives the copy");
	CHECK(count_addr(k->peers_ipaddr) == 3, "copy: 3 peers_ipaddr in order");
	CHECK(count_addr(k->cfg_dns) == 2 && count_addr(k->cfg_dhcp) == 1 &&
	    count_addr(k->cfg_nbns) == 1, "copy: dns/dhcp/nbns lists");
	CHECK(k->application_version != NULL, "copy: application_version");
	CHECK(count_alg(k->kmp_enc_alg) == 2 && count_alg(k->kmp_auth_method) == 2,
	    "copy: algorithm lists complete");
	CHECK(k->script[SCRIPT_PHASE1_UP] &&
	    strcmp(k->script[SCRIPT_PHASE1_UP], "/bin/up") == 0,
	    "script: repeated phase1_up is last-wins (HP-01)");
	CHECK(k->script[SCRIPT_PHASE2_DOWN] &&
	    strcmp(k->script[SCRIPT_PHASE2_DOWN], "/bin/down") == 0,
	    "copy: phase2_down hook copied (HS-01)");
	/* LCOPY-01: nested rc_log copied field by field, independently */
	{
		struct rcf_remote *rm2 = NULL;
		CHECK(k->plog && k->plog->logmode == RCT_LOGMODE_DEBUG &&
		    k->plog->logfile &&
		    rc_vmemcmp(k->plog->logfile, rc_str2vmem("/nonexistent/cc.log")) == 0,
		    "LCOPY-01: logmode and logfile copied exactly");
		if (rcf_get_remotebyindex(idx, &rm2) == 0 && rm2 && rm2->ikev2 &&
		    rm2->ikev2->plog) {
			CHECK(rm2->ikev2->plog != k->plog &&
			    rm2->ikev2->plog->logfile != k->plog->logfile,
			    "LCOPY-01: each copy owns its rc_log and logfile");
			rcf_free_remote(rm2);
			CHECK(k->plog->logfile->l == strlen("/nonexistent/cc.log"),
			    "LCOPY-01: freeing one copy leaves the other intact");
		} else
			CHECK(0, "LCOPY-01: second copy");
	}
	rcf_free_remote(rm);
	rc_vfree(idx);
}

static void sweep_remote(void)
{
	rc_vchar_t *idx = rc_str2vmem("cc_rm");
	long n, before, fails = 0, leaks = 0, hit_ok = 0;

	for (n = 1; n < 4000; n++) {
		struct rcf_remote *rm = NULL;
		int rc;

		before = live_now();
		g_count = 0; g_fail_at = n;
		rc = rcf_get_remotebyindex(idx, &rm);
		g_fail_at = 0;
		if (rc == 0) {
			if (g_count < n) {	/* nothing was failed: done */
				rcf_free_remote(rm);
				if (live_now() != before) leaks++;
				hit_ok = 1;
				break;
			}
			/* an allocation failed yet the copy "succeeded" */
			printf("  remote copy returned success with alloc #%ld failed\n", n);
			fails++;
			rcf_free_remote(rm);
		}
		if (live_now() != before) {
			printf("  remote copy: alloc #%ld failure leaked %ld blocks\n",
			    n, live_now() - before);
			leaks++;
		}
	}
	CHECK(hit_ok && n > 20, "oom: remote sweep reached an unfailed copy");
	CHECK(fails == 0, "oom: every failed remote allocation fails the copy (HS-01)");
	CHECK(leaks == 0, "oom: remote copy failure paths free everything (DC/ID/AL/PK, HS-02)");
	rc_vfree(idx);
}

/* PC-02/PC-03/SA-02: the policy -> ipsec list -> sa copy keeps order,
 * scalars and absent/present children; the selectorlist allocation sweep
 * (sweep_selectorlist) fails every allocation of this graph, including a
 * late failure in the third IPsec entry after two complete ones. */
static void test_policy_graph(void)
{
	struct rcf_selector *sl = NULL;
	struct rcf_ipsec *a, *b, *c;
	int ok;

	ok = rcf_get_selector("cc_sel", &sl) == 0 && sl && sl->pl &&
	    (a = sl->pl->ips) && (b = a->next) && (c = b->next) && !c->next;
	CHECK(ok, "PC-03: three IPsec proposals copied in order");
	if (!ok) { if (sl) rcf_free_selector(sl); return; }
	CHECK(a->ipsec_sa_lifetime_time == 3600 && a->sa_esp && !a->sa_ah &&
	    !a->sa_ipcomp, "PC-03: #1 ESP only, lifetime 3600");
	CHECK(b->ipsec_sa_lifetime_time == 7200 &&
	    b->ipsec_sa_lifetime_byte == 1048576 &&
	    b->ext_sequence == RCT_BOOL_ON && b->sa_ah && b->sa_esp &&
	    !b->sa_ipcomp, "PC-03: #2 AH+ESP, time/byte lifetime, ext_sequence");
	CHECK(c->sa_ah && !c->sa_esp && c->ext_sequence != RCT_BOOL_ON,
	    "PC-03: #3 AH only, ext_sequence unset");
	CHECK(b->sa_ah->sa_protocol == RCT_SATYPE_AH && b->sa_ah->spi == 4660 &&
	    count_alg(b->sa_ah->auth_alg) == 2 && b->sa_ah->enc_alg == NULL &&
	    b->sa_esp->spi == 0 && count_alg(b->sa_esp->enc_alg) == 2,
	    "SA-02: protocol, spi, present/absent algorithm lists");
	CHECK(b->sa_ah != c->sa_ah && b->sa_ah->auth_alg != c->sa_ah->auth_alg &&
	    a->sa_esp != b->sa_esp, "SA-02: each reference gets its own SA copy");
	CHECK(sl->pl->peers_sa_ipaddr && sl->pl->my_sa_ipaddr &&
	    sl->pl->pl_index && sl->pl->rm_index, "PC-02: policy indexes and SA addresses copied");
	rcf_free_selector(sl);
}

static void sweep_selectorlist(void)
{
	long n, before, leaks = 0, fails = 0, hit_ok = 0;

	for (n = 1; n < 8000; n++) {
		struct rcf_selector *sl = NULL;
		int rc;

		before = live_now();
		g_count = 0; g_fail_at = n;
		rc = rcf_get_selectorlist(&sl);
		g_fail_at = 0;
		if (rc == 0) {
			if (g_count < n) {
				free_sel_list(sl);
				if (live_now() != before) leaks++;
				hit_ok = 1;
				break;
			}
			printf("  selectorlist returned success with alloc #%ld failed\n", n);
			fails++;
			free_sel_list(sl);
		}
		if (live_now() != before) {
			printf("  selectorlist: alloc #%ld failure leaked %ld blocks\n",
			    n, live_now() - before);
			leaks++;
		}
	}
	CHECK(hit_ok && n > 20, "oom: selectorlist sweep reached an unfailed copy");
	CHECK(fails == 0, "oom: every failed selector allocation fails the list");
	CHECK(leaks == 0, "oom: selectorlist rollback frees the whole prefix (SCOPY-01/02)");
}

static void test_free_balance(void)
{
	struct rcf_selector *sl = NULL;
	long before = live_now();

	CHECK(rcf_get_selectorlist(&sl) == 0 && sl && sl->next,
	    "copy: two selectors listed");
	CHECK(sl && sl->tagged != NULL, "copy: selector tagged copied");
	free_sel_list(sl);
	CHECK(live_now() == before, "free: selector destructor releases tagged (SCOPY-01)");
}

static void test_reject_dup_sa(void)
{
	const char *p = write_conf("dup.conf", CONF_DUP_SA);
	long before = live_now();
	struct rcf_selector *sl = NULL;
	int rc;

	/* the SA set is built when the policy is resolved */
	rc = rcf_read(p, 0);
	if (rc == 0) {
		rc = rcf_get_selectorlist(&sl);
		if (rc == 0)
			free_sel_list(sl);
	}
	rcf_clean();
	CHECK(rc != 0, "reject: two ESP SAs in one ipsec are rejected");
	CHECK(live_now() == before, "reject: duplicate-SA rejection frees the SA (IPC-02)");
}

static void test_bad_second_element(void)
{
	long before = live_now();
	int rc1, rc2;

	rc1 = rcf_read(write_conf("bad1.conf", CONF_BAD_2ND_PORT), 0);
	rcf_clean();
	rc2 = rcf_read(write_conf("bad2.conf", CONF_BAD_2ND_FILE), 0);
	rcf_clean();
	CHECK(rc1 != 0 && rc2 != 0, "reject: bad port on the 2nd list element");
	CHECK(live_now() == before,
	    "reject: 2nd-element error frees the list once (no double free)");
}

static void sweep_read(const char *path)
{
	long n, before, leaks = 0;
	int hit_ok = 0;

	for (n = 1; n < 20000; n++) {
		int rc;

		before = live_now();
		g_count = 0; g_fail_at = n;
		rc = rcf_read(path, 0);
		g_fail_at = 0;
		if (rc == 0 && g_count < n) { rcf_clean(); hit_ok = 1;
			if (live_now() != before) leaks++;
			break; }
		rcf_clean();
		if (live_now() != before) {
			if (leaks < 10)
				printf("  rcf_read: alloc #%ld failure leaked %ld blocks\n",
				    n, live_now() - before);
			leaks++;
		}
	}
	CHECK(hit_ok, "oom: rcf_read sweep reached an unfailed parse");
	CHECK(leaks == 0, "oom: rcf_read failure paths leak nothing (IPC-01, SA-01, alglist)");
}

/*
 * PROTO-01..03 (HERMES_PROTOCOL_NUMBER_PARSING): the static rcf_setproto
 * through its real upper_layer_protocol caller (selector parse).  getprotobyname is wrapped to a controlled
 * fixture so no result depends on the host's /etc/protocols.
 */
struct protoent *__wrap_getprotobyname(const char *name)
{
	static char pname[] = "r2proto";
	static char *aliases[] = { NULL };
	static struct protoent pe = { pname, aliases, 200 };
	static struct protoent bad = { pname, aliases, 300 };

	if (strcmp(name, "r2proto") == 0)
		return &pe;
	if (strcmp(name, "r2wide") == 0)
		return &bad;
	return NULL;
}

static void test_proto(void)
{
	static const struct { const char *in; int ok; int val; } pc[] = {
		{ "0", 1, 0 }, { "6", 1, 6 }, { "255", 1, 255 },
		{ "0x11", 1, 17 }, { "021", 1, 17 },	/* base 0 kept (PROTO-03) */
		{ " 17", 1, 17 },			/* strtol leading space */
		{ "any", 1, RC_PROTO_ANY }, { "r2proto", 1, 200 },
		{ "", 0, 0 }, { " ", 0, 0 }, { "256", 0, 0 }, { "-1", 0, 0 },
		{ "-2", 0, 0 }, { "99999999999999999999", 0, 0 },
		{ "2147483648", 0, 0 }, { "6x", 0, 0 }, { "0x", 0, 0 },
		{ "nosuchproto", 0, 0 }, { "r2wide", 0, 0 }, { "ANY", 0, 0 },
	};
	char what[96];
	unsigned i;
	int r;

	/* real caller: selector upper_layer_protocol */
	{
		static const char *fmt =
		"remote p_rm { acceptable_kmp { ikev2; }; ikev2 { passive on; }; };\n"
		"selector p_sel { direction outbound; src \"10.0.0.0/24\";\n"
		"	dst \"10.0.1.0/24\"; upper_layer_protocol \"%s\";\n"
		"	policy_index p_pol; };\n"
		"policy p_pol { action auto_ipsec; remote_index p_rm;\n"
		"	ipsec_mode transport; ipsec_index { p_ips; }; ipsec_level require; };\n"
		"ipsec p_ips { sa_index p_esp; };\n"
		"sa p_esp { sa_protocol esp; esp_enc_alg { aes128_cbc; };\n"
		"	esp_auth_alg { hmac_sha2_256; }; };\n";
		char body[1024];
		long before = live_now();

		for (i = 0; i < sizeof(pc) / sizeof(pc[0]); i++) {
			struct rcf_selector *sl = NULL;
			int ok;

			snprintf(body, sizeof(body), fmt, pc[i].in);
			r = rcf_read(write_conf("proto.conf", body), 0);
			ok = r == 0 && rcf_get_selector("p_sel", &sl) == 0 &&
			    sl && sl->upper_layer_protocol == pc[i].val;
			if (sl)
				rcf_free_selector(sl);
			rcf_clean();
			snprintf(what, sizeof(what), "proto config: \"%s\" %s",
			    pc[i].in, pc[i].ok ? "selects it" : "rejected");
			CHECK(pc[i].ok ? ok : r != 0, what);
		}
		CHECK(live_now() == before, "proto config: rejection leaks nothing");
	}
}

/* INT-01/INT-03 (HERMES_CONFIG_INTEGER_CONVERSION): numeric text through
 * the grammar into an int directive */
static void test_numbers(void)
{
	static const struct { const char *dir, *in; int ok; long long val; } nc[] = {
		{ "kmp_sa_lifetime_byte", "0", 1, 0 },
		{ "kmp_sa_lifetime_byte", "2147483647", 1, 2147483647LL },
		{ "kmp_sa_lifetime_byte", "0x7fffffff", 1, 2147483647LL },
		{ "kmp_sa_lifetime_byte", "2147483648", 0, 0 },
		{ "kmp_sa_lifetime_byte", "1 GB", 1, 1073741824LL },
		{ "kmp_sa_lifetime_byte", "2 GB", 0, 0 },
		{ "kmp_sa_lifetime_byte", "17179869185 GB", 0, 0 },	/* wrapped to 1 GB */
		{ "kmp_sa_lifetime_byte", "9223372036854775807 KB", 0, 0 },
		{ "kmp_sa_lifetime_byte", "99999999999999999999", 0, 0 },	/* ERANGE */
		{ "kmp_sa_lifetime_byte", "-99999999999999999999", 0, 0 },
		{ "kmp_sa_lifetime_byte", "12abc", 0, 0 },
		{ "kmp_sa_lifetime_byte", "0x", 0, 0 },
		{ "kmp_sa_lifetime_time", "24 hour", 1, 86400 },
		{ "kmp_sa_lifetime_time", "596524 hour", 0, 0 },
		{ "kmp_sa_lifetime_time", "10675199116730 day", 0, 0 },	/* wraps */
		{ "kmp_sa_lifetime_time", "35791394 min", 1, 2147483640LL },
	};
	char body[512], what[128];
	unsigned i;

	for (i = 0; i < sizeof(nc) / sizeof(nc[0]); i++) {
		struct rcf_remote *rm = NULL;
		rc_vchar_t *idx = rc_vnew("n_rm", 4);
		int r, ok;
		long long got = -1;

		snprintf(body, sizeof(body),
		    "remote n_rm { acceptable_kmp { ikev2; };\n"
		    "	ikev2 { passive on; %s %s; }; };\n", nc[i].dir, nc[i].in);
		r = rcf_read(write_conf("num.conf", body), 0);
		if (r == 0 && rcf_get_remotebyindex(idx, &rm) == 0 && rm && rm->ikev2)
			got = strcmp(nc[i].dir, "kmp_sa_lifetime_time") == 0 ?
			    rm->ikev2->kmp_sa_lifetime_time :
			    rm->ikev2->kmp_sa_lifetime_byte;
		ok = nc[i].ok ? (r == 0 && got == nc[i].val) : r != 0;
		if (rm)
			rcf_free_remote(rm);
		rc_vfree(idx);
		rcf_clean();
		snprintf(what, sizeof(what), "INT: %s %s -> %s", nc[i].dir, nc[i].in,
		    nc[i].ok ? "exact value" : "rejected");
		CHECK(ok, what);
	}
	{ char b[300]; snprintf(b, sizeof(b), "%s/num.conf", g_dir); unlink(b); }
}

/* HERMES_SPI_CONFIG Q2/Q3: the sa "spi" directive is a full uint32_t,
 * copied through rcf_get_selector (Q4 copy line) */
static void test_spi(void)
{
	static const struct { const char *in; int ok; uint32_t val; } sc[] = {
		{ "256", 1, 256 }, { "0x7fffffff", 1, 0x7fffffffU },
		{ "2147483648", 1, 0x80000000U }, { "0xffffffff", 1, 0xffffffffU },
		{ "4294967295", 1, 0xffffffffU },
		{ "1", 1, 1 },			/* reserved: warned, still loads */
		{ "4294967296", 0, 0 }, { "99999999999999999999", 0, 0 },
		{ "-1", 0, 0 },
	};
	static const char *fmt =
	"remote s_rm { acceptable_kmp { ikev2; }; ikev2 { passive on; }; };\n"
	"selector s_sel { direction outbound; src \"10.0.0.0/24\";\n"
	"	dst \"10.0.1.0/24\"; policy_index s_pol; };\n"
	"policy s_pol { action auto_ipsec; remote_index s_rm;\n"
	"	ipsec_mode transport; ipsec_index { s_ips; }; ipsec_level require; };\n"
	"ipsec s_ips { sa_index s_esp; };\n"
	"sa s_esp { sa_protocol esp; esp_enc_alg { aes128_cbc; };\n"
	"	esp_auth_alg { hmac_sha2_256; }; spi %s; };\n";
	char body[1024], what[96];
	unsigned i;
	long before = live_now();

	for (i = 0; i < sizeof(sc) / sizeof(sc[0]); i++) {
		struct rcf_selector *sl = NULL;
		int r, ok;

		snprintf(body, sizeof(body), fmt, sc[i].in);
		r = rcf_read(write_conf("spi.conf", body), 0);
		ok = r == 0 && rcf_get_selector("s_sel", &sl) == 0 && sl &&
		    sl->pl && sl->pl->ips && sl->pl->ips->sa_esp &&
		    sl->pl->ips->sa_esp->spi == sc[i].val;
		if (sl)
			rcf_free_selector(sl);
		rcf_clean();
		snprintf(what, sizeof(what), "SPI: \"%s\" %s", sc[i].in,
		    sc[i].ok ? "exact value" : "rejected");
		CHECK(sc[i].ok ? ok : r != 0, what);
	}
	CHECK(live_now() == before, "SPI: rejection leaks nothing");
	{ char b[300]; snprintf(b, sizeof(b), "%s/spi.conf", g_dir); unlink(b); }
}

/* LOOK-02: duplicate names: first definition wins, later ones warned */
static void test_duplicates(void)
{
	static const char body[] =
	"remote d_rm { acceptable_kmp { ikev2; }; ikev2 { passive on; }; };\n"
	"selector d_sel { direction outbound; src \"10.0.0.0/24\";\n"
	"	dst \"10.0.1.0/24\"; policy_index d_pol; };\n"
	"policy d_pol { action auto_ipsec; remote_index d_rm;\n"
	"	ipsec_mode transport; ipsec_index { d_ips; }; ipsec_level require; };\n"
	"policy d_pol { action auto_ipsec; remote_index d_rm;\n"
	"	ipsec_mode tunnel; ipsec_index { d_ips; }; ipsec_level require; };\n"
	"ipsec d_ips { sa_index d_esp; };\n"
	"sa d_esp { sa_protocol esp; esp_enc_alg { aes128_cbc; };\n"
	"	esp_auth_alg { hmac_sha2_256; }; };\n"
	"sa d_esp { sa_protocol ah; ah_auth_alg { hmac_sha2_256; }; };\n";
	char logp[300], line[512];
	struct rcf_selector *sl = NULL;
	FILE *fp;
	int r, npol = 0, nsa = 0, ok;

	snprintf(logp, sizeof(logp), "%s/dup.log", g_dir);
	unlink(logp);
	plog_setmode(RCT_LOGMODE_NORMAL, logp, "cfcopy_test", 1, 0);
	r = rcf_read(write_conf("dupname.conf", body), 0);
	plog_setmode(RCT_LOGMODE_NORMAL, "/dev/null", "cfcopy_test", 1, 0);
	ok = r == 0 && rcf_get_selector("d_sel", &sl) == 0 && sl && sl->pl &&
	    sl->pl->ipsec_mode == RCT_IPSM_TRANSPORT &&
	    sl->pl->ips && sl->pl->ips->sa_esp != NULL;
	CHECK(ok, "LOOK-02: duplicate policy/sa names: the first definition is used");
	if (sl)
		rcf_free_selector(sl);
	rcf_clean();
	if ((fp = fopen(logp, "r")) != NULL) {
		while (fgets(line, sizeof(line), fp)) {
			if (strstr(line, "policy d_pol at 6 ") && strstr(line, "already defined at 4"))
				npol++;
			if (strstr(line, "sa d_esp at 11 ") && strstr(line, "already defined at 9"))
				nsa++;
		}
		fclose(fp);
	}
	CHECK(npol == 1 && nsa == 1, "LOOK-02: each ignored duplicate warned once with both locations");
	unlink(logp);
	{ char b[300]; snprintf(b, sizeof(b), "%s/dupname.conf", g_dir); unlink(b); }
}

/* ULP-01..03 (HERMES_SELECTOR_ULP_PARAMETERS) through the real grammar */
static void test_ulp(void)
{
	static const struct {
		const char *ulp; int before; int ok; int sport, dport;
	} uc[] = {
		{ "\"1\" 8 0", 0, 1, 8, 0 },		/* ICMP echo, code 0 */
		{ "\"1\" 8 0", 1, 1, 8, 0 },		/* directive before src/dst */
		{ "\"1\" 255 255", 0, 1, 255, 255 },
		{ "\"1\" 0", 0, 1, 0, 0 },
		{ "\"1\" 256", 0, 0, 0, 0 },
		{ "\"1\" 8 256", 0, 0, 0, 0 },
		{ "\"1\" -1", 0, 0, 0, 0 },
		{ "\"1\" 4294967304", 0, 0, 0, 0 },	/* not int-representable */
		{ "\"58\" 135", 0, 1, 135, 0 },		/* ICMPv6 type only */
		{ "\"135\" 5", 0, 1, 5, 0 },		/* MH type -> src */
		{ "\"135\" 5 6", 0, 1, 5, 0 },		/* extra ignored (warned) */
		{ "\"135\" 300", 0, 0, 0, 0 },
		{ "\"6\" 80", 0, 1, 0, 0 },		/* TCP: ignored (warned) */
		{ "\"6\" 80 443", 0, 1, 0, 0 },
	};
	char body[1024], what[128], ulpline[96];
	unsigned i;

	for (i = 0; i < sizeof(uc) / sizeof(uc[0]); i++) {
		struct rcf_selector *sl = NULL;
		struct rc_addrlist *al;
		int r, ok, n = 0;

		snprintf(ulpline, sizeof(ulpline), "upper_layer_protocol %s;", uc[i].ulp);
		snprintf(body, sizeof(body),
		"remote u_rm { acceptable_kmp { ikev2; }; ikev2 { passive on; }; };\n"
		"selector u_sel { direction outbound; %s\n"
		"	src { \"10.0.0.1\"; \"10.0.0.2\"; }; dst { \"10.0.1.1\"; \"10.0.1.2\"; };\n"
		"	%s policy_index u_pol; };\n"
		"policy u_pol { action auto_ipsec; remote_index u_rm;\n"
		"	ipsec_mode transport; ipsec_index { u_ips; }; ipsec_level require; };\n"
		"ipsec u_ips { sa_index u_esp; };\n"
		"sa u_esp { sa_protocol esp; esp_enc_alg { aes128_cbc; };\n"
		"	esp_auth_alg { hmac_sha2_256; }; };\n",
		uc[i].before ? ulpline : "", uc[i].before ? "" : ulpline);
		r = rcf_read(write_conf("ulp.conf", body), 0);
		ok = r == 0 && rcf_get_selector("u_sel", &sl) == 0 && sl;
		if (ok) {
			for (al = sl->src; al; al = al->next, n++)
				if (al->port != uc[i].sport) ok = 0;
			for (al = sl->dst; al; al = al->next, n++)
				if (al->port != uc[i].dport) ok = 0;
			if (n != 4) ok = 0;
		}
		if (sl)
			rcf_free_selector(sl);
		rcf_clean();
		snprintf(what, sizeof(what), "ULP: %s%s -> %s", uc[i].ulp,
		    uc[i].before ? " (before src/dst)" : "",
		    uc[i].ok ? "every node set" : "rejected");
		CHECK(uc[i].ok ? ok : r != 0, what);
	}
	{ char b[300]; snprintf(b, sizeof(b), "%s/ulp.conf", g_dir); unlink(b); }
}

int
main(int argc, char **argv)
{
	const char *conf;

	(void)argc;
	if (mkdtemp(g_dir) == NULL) { perror("mkdtemp"); return 1; }
	if (rbuf_init(8, 80, 4, 160, 4)) { printf("rbuf_init failed\n"); return 1; }
	plog_setmode(getenv("CFCOPY_VERBOSE") ? RCT_LOGMODE_DEBUG : RCT_LOGMODE_NORMAL, getenv("CFCOPY_VERBOSE") ? NULL : "/dev/null", argv[0], 1, getenv("CFCOPY_VERBOSE") != NULL);
	conf = write_conf("ok.conf", CONF_OK);
	g_track = 1;
	if (rcf_read(conf, getenv("CFCOPY_VERBOSE") ? RCF_PARSE_DEBUG : 0)) {
		printf("FAIL: fixture config parse\n");
		return 1;
	}
	test_copy();
	test_free_balance();
	test_policy_graph();
	sweep_remote();
	sweep_selectorlist();
	rcf_clean();
	test_reject_dup_sa();
	test_bad_second_element();
	test_proto();
	test_numbers();
	test_spi();
	test_duplicates();
	test_ulp();
	if (getenv("CFCOPY_READ_N")) {	/* debug: one injected read, then LSan */
		static void *snap[TRK_SLOTS];
		unsigned i;
		live_now();
		memcpy(snap, g_live, sizeof(snap));
		g_count = 0; g_fail_at = atol(getenv("CFCOPY_READ_N"));
		(void)rcf_read(write_conf("ok3.conf", CONF_OK), 0);
		g_fail_at = 0; rcf_clean(); live_now();
		for (i = 0; i < TRK_SLOTS; i++)
			if (g_live[i] && g_live[i] != snap[i])
				printf("new live block %p from %p\n", g_live[i], g_live_ra[i]);
		return 0;
	}
	if (getenv("CFCOPY_SKIP_READ_SWEEP") == NULL)
		sweep_read(write_conf("ok2.conf", CONF_OK));
	g_track = 0;
	unlink(conf);
	{ char b[300]; snprintf(b, sizeof(b), "%s/dup.conf", g_dir); unlink(b);
	  snprintf(b, sizeof(b), "%s/ok2.conf", g_dir); unlink(b);
	  snprintf(b, sizeof(b), "%s/bad1.conf", g_dir); unlink(b);
	  snprintf(b, sizeof(b), "%s/bad2.conf", g_dir); unlink(b);
	  snprintf(b, sizeof(b), "%s/proto.conf", g_dir); unlink(b); }
	rmdir(g_dir);
	printf("%s: %d failure(s)\n", g_failures ? "FAIL" : "PASS", g_failures);
	return g_failures ? 1 : 0;
}
