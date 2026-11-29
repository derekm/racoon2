/*
 * memcmp_test.c -- byte semantics of the lib/memcmp.c replacement
 * (HERMES_MEMCMP_FALLBACK_SELECTION MC-02).  The replacement is compiled
 * here under a test-only name so neither a builtin nor libc can stand in
 * for it.  Buffers are exact-size heap blocks so ASan flags any read past
 * the requested count; results are compared with a byte-wise oracle.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#define RC_MEMCMP_NAME	rc_test_memcmp
#include "memcmp.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures;
#define CHECK(cond, name) \
	do { if (cond) printf("ok:   %s\n", name); \
	     else { printf("FAIL: %s\n", name); g_failures++; } } while (0)

static int sgn(int v) { return (v > 0) - (v < 0); }

static int oracle(const unsigned char *a, const unsigned char *b, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return a[i] < b[i] ? -1 : 1;
	return 0;
}

static unsigned char *dup_exact(const void *src, size_t n)
{
	unsigned char *p = malloc(n ? n : 1);
	if (p == NULL) exit(99);
	memcpy(p, src, n);
	return p;
}

int
main(void)
{
	unsigned char a[16], b[16], *x, *y;
	unsigned long seed = 12345;
	int i, ok;

	a[0] = 0x80; b[0] = 0x7f;
	CHECK(rc_test_memcmp(a, b, 1) > 0, "MC-02: 0x80 > 0x7f (unsigned)");
	a[0] = 0xff; b[0] = 0x00;
	CHECK(rc_test_memcmp(a, b, 1) > 0 && rc_test_memcmp(b, a, 1) < 0,
	    "MC-02: 0xff > 0x00 and sign reverses");

	memset(a, 0, sizeof(a)); memset(b, 0, sizeof(b));
	a[5] = 'x'; b[5] = 'x';
	CHECK(rc_test_memcmp(a, b, 16) == 0, "MC-02: equal buffers with NUL bytes compare equal");
	b[9] = 1;
	CHECK(rc_test_memcmp(a, b, 16) < 0, "MC-02: difference after an embedded NUL is seen");
	CHECK(rc_test_memcmp(a, b, 9) == 0, "MC-02: difference just past n ignored");
	b[9] = 0;
	b[0] = 1;
	CHECK(rc_test_memcmp(a, b, 16) < 0, "MC-02: first byte differs");
	b[0] = 0; b[15] = 2;
	CHECK(rc_test_memcmp(a, b, 16) < 0 && rc_test_memcmp(a, b, 15) == 0,
	    "MC-02: last byte differs; excluded when n stops before it");
	b[15] = 0;

	/* exact allocation boundaries: n == size, any over-read trips ASan */
	x = dup_exact("abc\0def", 7); y = dup_exact("abc\0deg", 7);
	CHECK(rc_test_memcmp(x, y, 7) < 0 && rc_test_memcmp(x, y, 6) == 0,
	    "MC-02: exact-size blocks, no read past n");
	CHECK(rc_test_memcmp(x + 1, y + 1, 6) < 0, "MC-02: misaligned start");
	free(x); free(y);
	x = dup_exact("", 0); y = dup_exact("", 0);
	CHECK(rc_test_memcmp(x, y, 0) == 0, "MC-02: zero length on valid objects is 0");
	free(x); free(y);

	/* random binary cases against the oracle */
	ok = 1;
	for (i = 0; i < 20000; i++) {
		size_t n = (size_t)(i % 17), k;
		for (k = 0; k < n; k++) {
			seed = seed * 1103515245UL + 12345UL;
			a[k] = (unsigned char)(seed >> 16);
			b[k] = (seed >> 8) & 3 ? a[k] : (unsigned char)(seed >> 24);
		}
		x = dup_exact(a, n); y = dup_exact(b, n);
		if (sgn(rc_test_memcmp(x, y, n)) != oracle(x, y, n))
			ok = 0;
		free(x); free(y);
	}
	CHECK(ok, "MC-02: 20000 generated binary cases agree with byte-wise oracle");

	printf("%s: %d failure(s)\n", g_failures ? "FAIL" : "PASS", g_failures);
	return g_failures ? 1 : 0;
}
