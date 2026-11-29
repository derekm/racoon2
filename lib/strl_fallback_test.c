/*
 * strl_fallback_test - forced-fallback pins for lib/strlcat.c and
 * lib/strlcpy.c (HERMES_STRLCAT_FALLBACK CAT-01..03, HERMES_STRLCPY_
 * FALLBACK SC-01/SC-03).  AC_REPLACE_FUNCS only builds these objects
 * where libc lacks the function (glibc >= 2.38 and the BSDs have them),
 * so a native build never exercises them: this test #includes each
 * source under a test-only name so it can never resolve libc's copy.
 * Exact-capacity destinations end at an inaccessible guard page, so
 * any read at dst[siz] faults (with or without a sanitizer).
 * Extensionless test: the sample-wrapper LOG_COMPILER passes an
 * (ignored) sample config path.
 */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#define strlcat r2_fallback_strlcat
#define strlcpy r2_fallback_strlcpy
#include "strlcat.c"
#include "strlcpy.c"
#undef strlcat
#undef strlcpy

static int fails;
static void
chk(const char *what, int ok)
{
	printf("%s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		fails++;
}

/* n bytes ending exactly at a PROT_NONE page */
static char *guard_base;
static size_t guard_len;
static char *
guarded(size_t n)
{
	long pg = sysconf(_SC_PAGESIZE);

	guard_len = 2 * (size_t)pg;
	guard_base = mmap(NULL, guard_len, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guard_base == MAP_FAILED || mprotect(guard_base + pg, pg, PROT_NONE))
		exit(99);
	return guard_base + pg - n;
}
static void
unguard(void)
{
	munmap(guard_base, guard_len);
}

struct catcase { const char *init; size_t siz; const char *src;
	size_t ret; const char *out; };

int
main(void)
{
	static const struct catcase cc[] = {
		{ "",   1, "cd", 2, "" },
		{ "a",  2, "cd", 3, "a" },
		{ "ab", 4, "cd", 4, "abc" },
		{ "ab", 5, "cd", 4, "abcd" },
		{ "ab", 3, "",   2, "ab" },
		{ "ab", 8, "cd", 4, "abcd" },
	};
	char buf[16], what[96];
	char *d;
	size_t i, r;

	/* CAT-02/03 functional table (canary after the terminator) */
	for (i = 0; i < sizeof(cc) / sizeof(cc[0]); i++) {
		memset(buf, 'Z', sizeof(buf));
		memcpy(buf, cc[i].init, strlen(cc[i].init) + 1);
		r = r2_fallback_strlcat(buf, cc[i].src, cc[i].siz);
		snprintf(what, sizeof(what), "CAT \"%s\"+\"%s\" siz=%zu -> %zu \"%s\"",
		    cc[i].init, cc[i].src, cc[i].siz, cc[i].ret, cc[i].out);
		{
			size_t k, hi = strlen(cc[i].init) > strlen(cc[i].out) ?
			    strlen(cc[i].init) : strlen(cc[i].out);
			int ok = r == cc[i].ret && strcmp(buf, cc[i].out) == 0;

			for (k = hi + 1; k < sizeof(buf); k++)
				ok &= buf[k] == 'Z';	/* nothing past the NUL */
			chk(what, ok);
		}
	}

	/* CAT-01: unterminated, exactly siz bytes, guard page after */
	d = guarded(3);
	memcpy(d, "abc", 3);
	r = r2_fallback_strlcat(d, "cd", 3);
	chk("CAT-01 unterminated siz=3: no read past dst[2], ret 5, unchanged",
	    r == 5 && memcmp(d, "abc", 3) == 0);
	unguard();

	/* CAT-01: siz 0 never touches dst (dst points at the guard page) */
	d = guarded(0);
	r = r2_fallback_strlcat(d, "cd", 0);
	chk("CAT-01 siz=0: no destination access, ret 2", r == 2);
	unguard();

	/* exact-fit terminated destination at the boundary still appends */
	d = guarded(4);
	memcpy(d, "a\0\0\0", 4);
	r = r2_fallback_strlcat(d, "bcd", 4);
	chk("CAT boundary: \"a\"+\"bcd\" siz=4 -> \"abc\", ret 4",
	    r == 4 && strcmp(d, "abc") == 0);
	unguard();

	/* SC-01 acceptance matrix */
	{
		static const struct { const char *src; size_t siz; size_t ret;
			const char *out; } sc[] = {
			{ "",    0, 0, NULL },
			{ "",    1, 0, "" },
			{ "abc", 0, 3, NULL },
			{ "abc", 1, 3, "" },
			{ "abc", 3, 3, "ab" },
			{ "abc", 4, 3, "abc" },
			{ "abc", 8, 3, "abc" },
			{ "abcdefghijk", 5, 11, "abcd" },
		};
		for (i = 0; i < sizeof(sc) / sizeof(sc[0]); i++) {
			size_t k, ok = 1, olen;

			memset(buf, 'Z', sizeof(buf));
			r = r2_fallback_strlcpy(buf, sc[i].src, sc[i].siz);
			if (sc[i].out == NULL) {
				for (k = 0; k < sizeof(buf); k++)
					ok &= buf[k] == 'Z';
			} else {
				olen = strlen(sc[i].out);
				ok = strcmp(buf, sc[i].out) == 0;
				for (k = olen + 1; k < sizeof(buf); k++)
					ok &= buf[k] == 'Z' || k < sc[i].siz;
				/* nothing written at or beyond siz */
				for (k = sc[i].siz; k < sizeof(buf); k++)
					ok &= buf[k] == 'Z';
			}
			snprintf(what, sizeof(what), "SC-01 \"%s\" siz=%zu -> %zu",
			    sc[i].src, sc[i].siz, sc[i].ret);
			chk(what, ok && r == sc[i].ret);
		}
		/* exact-capacity copy ending at the guard page */
		d = guarded(4);
		r = r2_fallback_strlcpy(d, "abc", 4);
		chk("SC-01 exact fit at guard: \"abc\" siz=4", r == 3 &&
		    strcmp(d, "abc") == 0);
		unguard();
		d = guarded(0);
		r = r2_fallback_strlcpy(d, "abc", 0);
		chk("SC-01 siz=0 at guard: no destination access", r == 3);
		unguard();
	}

	printf("STRL_FALLBACK_FAILS=%d\n", fails);
	return fails ? 1 : 0;
}
