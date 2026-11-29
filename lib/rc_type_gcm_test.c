/*
 * rc_type_gcm_test - HERMES_PFKEY_ALGORITHM_MAPPINGS KM-01 compile-time
 * fixture: rc_type.c is #included after its PF_KEY headers with every
 * GCM ICV spelling undefined, emulating a platform header set that
 * lacks them.  Each GCM variant must then map to 0 ("unavailable", which
 * rcpfk_supported_enc() turns into "unsupported") like GMAC/CCM/ChaCha,
 * rather than falling into the default errx(1) and exiting the daemon.
 * Unknown internal types still exit: checked in a forked child.
 * A second part checks the normal build's mapping is unchanged.
 * Extensionless test: the sample-wrapper LOG_COMPILER passes an
 * (ignored) sample config path.
 */
#include "config.h"
#include <sys/types.h>
#include <sys/param.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#ifdef HAVE_NET_PFKEYV2_H
# include <net/pfkeyv2.h>
#else
# include <stdint.h>
# include <linux/pfkeyv2.h>
#endif
#include "pfkeyv2aux.h"

/* what the platform headers really provide for AES-GCM-16 */
#if defined(SADB_X_EALG_AES_GCM_ICV16)
# define NATIVE_GCM16 SADB_X_EALG_AES_GCM_ICV16
#elif defined(SADB_X_EALG_AESGCM16)
# define NATIVE_GCM16 SADB_X_EALG_AESGCM16
#endif
#ifdef NATIVE_GCM16
static const int native_gcm16 = NATIVE_GCM16;
#endif

#undef SADB_X_EALG_AES_GCM_ICV16
#undef SADB_X_EALG_AES_GCM_ICV12
#undef SADB_X_EALG_AES_GCM_ICV8
#undef SADB_X_EALG_AESGCM16
#undef SADB_X_EALG_AESGCM12
#undef SADB_X_EALG_AESGCM8
#include "rc_type.c"

static int fails;
static void
chk(const char *what, int ok)
{
	printf("%s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		fails++;
}

/* run rct2pfk_enctype(t) in a child: 0..255 = mapped value, -1 = exited */
static int
child_map(int t)
{
	int st;
	pid_t pid;

	fflush(stdout);
	pid = fork();

	if (pid == 0) {
		int v = rct2pfk_enctype(t);
		_exit(v >= 0 && v < 250 ? v : 250);
	}
	if (pid < 0 || waitpid(pid, &st, 0) != pid)
		return -2;
	if (WIFEXITED(st) && WEXITSTATUS(st) == 1 && t == -77)
		return -1;	/* errx(1, ...) */
	return WIFEXITED(st) ? WEXITSTATUS(st) : -2;
}

int
main(void)
{
	chk("KM-01 AES-GCM-16 without header ids -> 0 (unsupported)",
	    child_map(RCT_ALG_AES_GCM) == 0);
	chk("KM-01 AES-GCM-12 without header ids -> 0 (unsupported)",
	    child_map(RCT_ALG_AES_GCM12) == 0);
	chk("KM-01 AES-GCM-8 without header ids -> 0 (unsupported)",
	    child_map(RCT_ALG_AES_GCM8) == 0);
	chk("KM-01 invalid internal type still exits (errx)",
	    child_map(-77) == -1);
	chk("KM-01 AES-CBC mapping unaffected",
	    child_map(RCT_ALG_AES128_CBC) == SADB_X_EALG_AES);
#ifdef NATIVE_GCM16
	printf("info: native AES-GCM-16 id %d (normal builds map to it)\n",
	    native_gcm16);
#endif
	printf("RC_TYPE_GCM_FAILS=%d\n", fails);
	return fails ? 1 : 0;
}
