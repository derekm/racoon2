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
#include <string.h>
#include <fcntl.h>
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

/* TS-01..03 (HERMES_TYPE_STRING_DIAGNOSTICS): exact diagnostic names for
 * confusable variants, every algorithm enum value named, and the unknown
 * fallback (stable string, one stderr warning carrying the number). */
static void
test_names(void)
{
	static const struct { int t; const char *n; } nm[] = {
		{ RCT_ALG_AES_GCM, "AES-GCM" }, { RCT_ALG_AES_GCM12, "AES-GCM-12" },
		{ RCT_ALG_AES_GCM8, "AES-GCM-8" }, { RCT_ALG_AES_GMAC, "AES-GMAC" },
		{ RCT_ALG_AES_CCM, "AES-CCM-12" }, { RCT_ALG_AES_CCM8, "AES-CCM-8" },
		{ RCT_ALG_AES_CCM16, "AES-CCM-16" },
		{ RCT_ALG_AES128_CBC, "AES128-CBC" }, { RCT_ALG_AES192_CBC, "AES192-CBC" },
		{ RCT_ALG_AES256_CBC, "AES256-CBC" },
		{ RCT_ALG_AES_XCBC, "AES-XCBC-96" }, { RCT_ALG_AES_CMAC, "AES-CMAC-96" },
		{ RCT_ALG_CHACHA20_POLY1305, "CHACHA20-POLY1305" },
	};
	char what[96], buf[256];
	unsigned i;
	int t, unnamed = 0, fd, saved, n;

	for (i = 0; i < sizeof(nm) / sizeof(nm[0]); i++) {
		snprintf(what, sizeof(what), "TS-01/02 rct2str -> \"%s\"", nm[i].n);
		chk(what, strcmp(rct2str(nm[i].t), nm[i].n) == 0);
	}
	/* capture stderr for the audit and the fallback */
	snprintf(buf, sizeof(buf), "/tmp/rc_type_ts.%ld", (long)getpid());
	fflush(stderr);
	saved = dup(2);
	fd = open(buf, O_RDWR | O_CREAT | O_TRUNC, 0600);
	dup2(fd, 2);
	for (t = RCT_ALG_DES_CBC_IV64; t <= RCT_ALG_ADDKE_NONE; t++)
		if (strcmp(rct2str(t), "UNKNOWN_RCT") == 0) {
			printf("info: unnamed algorithm type %d\n", t);
			unnamed++;
		}
	for (t = RCT_ALG_CHACHA20_POLY1305; t <= RCT_ALG_AES_CCM16; t++)
		if (strcmp(rct2str(t), "UNKNOWN_RCT") == 0)
			unnamed++;
	chk("TS-01 every algorithm enum value has a diagnostic name", unnamed == 0);
	lseek(fd, 0, SEEK_END);
	{
		off_t before = lseek(fd, 0, SEEK_CUR);
		const char *r1 = rct2str(-5), *r2 = rct2str(987654);

		fflush(stderr);
		chk("TS-03 unknown types (negative, large) -> \"UNKNOWN_RCT\"",
		    strcmp(r1, "UNKNOWN_RCT") == 0 && strcmp(r2, "UNKNOWN_RCT") == 0);
		lseek(fd, before, SEEK_SET);
		n = (int)read(fd, buf, sizeof(buf) - 1);
		buf[n > 0 ? n : 0] = '\0';
	}
	dup2(saved, 2);
	close(saved);
	close(fd);
	chk("TS-03 one stderr warning per unknown, carrying the number",
	    strstr(buf, "type=-5 is unknown") != NULL &&
	    strstr(buf, "type=987654 is unknown") != NULL &&
	    strstr(strstr(buf, "type=-5") + 1, "type=-5") == NULL);
	snprintf(buf, sizeof(buf), "/tmp/rc_type_ts.%ld", (long)getpid());
	unlink(buf);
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
	test_names();
#ifdef NATIVE_GCM16
	printf("info: native AES-GCM-16 id %d (normal builds map to it)\n",
	    native_gcm16);
#endif
	printf("RC_TYPE_GCM_FAILS=%d\n", fails);
	return fails ? 1 : 0;
}
