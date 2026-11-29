/*
 * memcmp.c -- replacement used only when configure's AC_FUNC_MEMCMP finds
 * the system memcmp unsuitable (ac_cv_func_memcmp_working=no, which is
 * also its default when cross-compiling).  HERMES_MEMCMP_FALLBACK_SELECTION
 * MC-01: this file used to be empty, so a failed probe linked the very
 * libc memcmp it had rejected.  Compares as unsigned char (C11 7.24.4.1);
 * reads exactly n bytes of each object and no more; not constant-time.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stddef.h>

#ifndef RC_MEMCMP_NAME
#define RC_MEMCMP_NAME	memcmp
#endif

int
RC_MEMCMP_NAME(const void *s1, const void *s2, size_t n)
{
	const unsigned char *p1 = s1, *p2 = s2;

	for (; n != 0; n--, p1++, p2++)
		if (*p1 != *p2)
			return (*p1 < *p2) ? -1 : 1;
	return 0;
}
