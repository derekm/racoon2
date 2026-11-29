/*
 * rc_type_alias_test (HERMES_PFKEY_ALGORITHM_MAPPINGS KM-02/KM-03): pin the
 * branch precedence of the PF_KEY id spellings rct2pfk_enctype() and
 * rct2pfk_authtype() accept.  rc_type.c is #included after its PF_KEY
 * headers with every GCM/CCM/CMAC spelling replaced by a synthetic,
 * distinguishable id (100s = first-choice spelling, 200s = second, ...),
 * then only the spellings at or above ALIAS_LEVEL are kept.  Each build
 * therefore proves which spelling wins when several coexist, that every
 * ICV length maps only to its own length's id, and that a missing id is 0.
 *
 * Copyright (C) 2026 racoon2 contributors.  BSD-3-Clause (see COPYRIGHT).
 */
#include "config.h"
#include <sys/types.h>
#include <sys/param.h>
#include <stdio.h>
#ifdef HAVE_NET_PFKEYV2_H
# include <net/pfkeyv2.h>
#else
# include <stdint.h>
# include <linux/pfkeyv2.h>
#endif
#include "pfkeyv2aux.h"

#ifndef ALIAS_LEVEL
# define ALIAS_LEVEL 1
#endif

#undef SADB_X_EALG_AES_GCM_ICV8
#undef SADB_X_EALG_AES_GCM_ICV12
#undef SADB_X_EALG_AES_GCM_ICV16
#undef SADB_X_EALG_AESGCM8
#undef SADB_X_EALG_AESGCM12
#undef SADB_X_EALG_AESGCM16
#undef SADB_X_EALG_AES_CCM_ICV8
#undef SADB_X_EALG_AES_CCM_ICV12
#undef SADB_X_EALG_AES_CCM_ICV16
#undef SADB_X_EALG_AESCCM8
#undef SADB_X_EALG_AESCCM12
#undef SADB_X_EALG_AESCCM16
#undef SADB_X_EALG_AES_CCM8
#undef SADB_X_EALG_AES_CCM16
#undef SADB_X_EALG_AES_CCM
#undef SADB_X_EALG_AESCCM
#undef SADB_X_AALG_AES_CMAC_96

#if ALIAS_LEVEL <= 1
# define SADB_X_EALG_AES_GCM_ICV8	118
# define SADB_X_EALG_AES_GCM_ICV12	119
# define SADB_X_EALG_AES_GCM_ICV16	120
# define SADB_X_EALG_AES_CCM_ICV8	114
# define SADB_X_EALG_AES_CCM_ICV12	115
# define SADB_X_EALG_AES_CCM_ICV16	116
# define SADB_X_AALG_AES_CMAC_96	199
#endif
#if ALIAS_LEVEL <= 2
# define SADB_X_EALG_AESGCM8		218
# define SADB_X_EALG_AESGCM12		219
# define SADB_X_EALG_AESGCM16		220
# define SADB_X_EALG_AESCCM8		214
# define SADB_X_EALG_AESCCM12		215
# define SADB_X_EALG_AESCCM16		216
#endif
#if ALIAS_LEVEL <= 3
# define SADB_X_EALG_AES_CCM8		314
# define SADB_X_EALG_AES_CCM		315
# define SADB_X_EALG_AES_CCM16		316
#endif
#if ALIAS_LEVEL <= 4
# define SADB_X_EALG_AESCCM		415
#endif

#include "rc_type.c"

static int fails;

static void
expect(const char *what, int got, int want)
{
	printf("%s: level %d %s = %d (want %d)\n", got == want ? "ok  " : "FAIL",
	    ALIAS_LEVEL, what, got, want);
	if (got != want)
		fails++;
}

int
main(void)
{
	static const int gcm[5][3] = {
		{ 0, 0, 0 },
		{ 118, 119, 120 }, { 218, 219, 220 }, { 0, 0, 0 }, { 0, 0, 0 },
	};
	static const int ccm[6][3] = {
		{ 0, 0, 0 },
		{ 114, 115, 116 }, { 214, 215, 216 }, { 314, 315, 316 },
		{ 0, 415, 0 }, { 0, 0, 0 },
	};
	int l = ALIAS_LEVEL;

	expect("GCM8", rct2pfk_enctype(RCT_ALG_AES_GCM8), gcm[l < 5 ? l : 4][0]);
	expect("GCM12", rct2pfk_enctype(RCT_ALG_AES_GCM12), gcm[l < 5 ? l : 4][1]);
	expect("GCM16", rct2pfk_enctype(RCT_ALG_AES_GCM), gcm[l < 5 ? l : 4][2]);
	expect("CCM8", rct2pfk_enctype(RCT_ALG_AES_CCM8), ccm[l][0]);
	expect("CCM12", rct2pfk_enctype(RCT_ALG_AES_CCM), ccm[l][1]);
	expect("CCM16", rct2pfk_enctype(RCT_ALG_AES_CCM16), ccm[l][2]);
	expect("CMAC", rct2pfk_authtype(RCT_ALG_AES_CMAC), l <= 1 ? 199 : 0);
	/* shared-id AES-CBC stays one id for every key size (KM-04) */
	expect("AES192", rct2pfk_enctype(RCT_ALG_AES192_CBC), SADB_X_EALG_AES);
	expect("AES256", rct2pfk_enctype(RCT_ALG_AES256_CBC),
	    rct2pfk_enctype(RCT_ALG_AES128_CBC));
	printf("RC_TYPE_ALIAS_FAILS=%d\n", fails);
	return fails ? 1 : 0;
}
