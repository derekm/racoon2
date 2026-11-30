/*
 * us_backend_test (HERMES_USERSPACE_BACKEND_TASKS HUS-01..03): the
 * userspace (R2DP) backend, #included so it runs in every build whatever
 * --with-km-backend selected.  No daemons, no kernel state: the
 * "consumer" is a unix datagram socket in a private 0700 directory.
 *   HUS-01  best-effort mirror: a vanished consumer does not fail the
 *           operation (loopback completion still queued); required mode
 *           (RACOON2_DATAPLANE_REQUIRED=1): consumer receives the record
 *           first, a vanished consumer fails with the send errno and NO
 *           loopback completion is queued; required without a socket
 *           fails rcpfk_init.
 *   HUS-02  supported_auth/enc accept ESP/AH algorithms only; unknown and
 *           non-ESP ids are refused.
 *   HUS-03  acquire / spdget / spddump / migrate fail with EOPNOTSUPP and
 *           queue nothing.
 *
 * Copyright (C) 2026 racoon2 contributors.  BSD-3-Clause (see COPYRIGHT).
 */
#include "if_userspace.c"

#include <sys/stat.h>

static int fails;

static void
ck(int ok, const char *what)
{
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		fails++;
}

static struct rcpfk_cb no_cb;

static int
pending(int fd)
{
	char b[US_BUFLEN];

	return recv(fd, b, sizeof(b), MSG_DONTWAIT) > 0;
}

static int
consumer(const char *path)
{
	struct sockaddr_un un;
	int fd = socket(AF_UNIX, SOCK_DGRAM, 0);

	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	snprintf(un.sun_path, sizeof(un.sun_path), "%s", path);
	unlink(path);
	if (fd < 0 || bind(fd, (struct sockaddr *)&un, sizeof(un)) < 0) {
		perror("consumer");
		exit(99);
	}
	return fd;
}

static void
mkmsg(struct rcpfk_msg *rc, struct sockaddr_in *s, struct sockaddr_in *d)
{
	memset(s, 0, sizeof(*s));
	s->sin_family = AF_INET;
#ifdef HAVE_SA_LEN
	s->sin_len = sizeof(*s);
#endif
	inet_pton(AF_INET, "192.0.2.1", &s->sin_addr);
	*d = *s;
	inet_pton(AF_INET, "192.0.2.2", &d->sin_addr);
	rc->sa_src = (struct sockaddr *)s;
	rc->sa_dst = (struct sockaddr *)d;
	rc->satype = RCT_SATYPE_ESP;
	rc->samode = RCT_IPSM_TUNNEL;
	rc->enctype = RCT_ALG_AES128_CBC;
	rc->authtype = RCT_ALG_HMAC_SHA2_256;
	rc->spi = htonl(0x1234);
}

static void
run(int required, const char *dir)
{
	char path[256], what[160];
	struct rcpfk_msg rc;
	struct sockaddr_in s, d;
	int cfd;
	const char *m = required ? "required" : "best-effort";

	snprintf(path, sizeof(path), "%s/dp.sock", dir);
	cfd = consumer(path);
	setenv("RACOON2_DATAPLANE_SOCK", path, 1);
	if (required)
		setenv("RACOON2_DATAPLANE_REQUIRED", "1", 1);
	else
		unsetenv("RACOON2_DATAPLANE_REQUIRED");
	memset(&rc, 0, sizeof(rc));
	snprintf(what, sizeof(what), "HUS-01 %s: init with consumer", m);
	ck(rcpfk_init(&rc, &no_cb) == 0, what);
	mkmsg(&rc, &s, &d);

	snprintf(what, sizeof(what), "HUS-01 %s: add succeeds, consumer and "
	    "loopback each get one record", m);
	ck(rcpfk_send_add(&rc) == 0 && pending(cfd) && !pending(cfd) &&
	    pending(rc.so) && !pending(rc.so), what);

	/* HUS-03: unsupported operations queue nothing anywhere */
	rc.eno = 0;
	ck(rcpfk_send_acquire(&rc) == -1 && rc.eno == EOPNOTSUPP,
	    "HUS-03 acquire -> EOPNOTSUPP");
	rc.eno = 0;
	ck(rcpfk_send_spdget(&rc) == -1 && rc.eno == EOPNOTSUPP,
	    "HUS-03 spdget -> EOPNOTSUPP");
	rc.eno = 0;
	ck(rcpfk_send_spddump(&rc) == -1 && rc.eno == EOPNOTSUPP,
	    "HUS-03 spddump -> EOPNOTSUPP");
	rc.eno = 0;
	ck(rcpfk_send_migrate(&rc) == -1 && rc.eno == EOPNOTSUPP,
	    "HUS-03 migrate -> EOPNOTSUPP");
	ck(!pending(cfd) && !pending(rc.so),
	    "HUS-03 unsupported operations queued nothing");

	/* the consumer goes away */
	close(cfd);
	unlink(path);
	rc.eno = 0;
	if (required) {
		ck(rcpfk_send_add(&rc) == -1 && rc.eno != 0,
		    "HUS-01 required: vanished consumer fails the add");
		/* Linux returns ECONNREFUSED for a connected unix datagram
		 * whose peer closed. FreeBSD and NetBSD return ECONNRESET.
		 * ENOENT, ENOTCONN and EPIPE are the other peer-gone codes.
		 * Print the errno so a new one is visible in the CI log. */
		if (!(rc.eno == ECONNREFUSED || rc.eno == ENOENT ||
		    rc.eno == ENOTCONN || rc.eno == EPIPE ||
		    rc.eno == ECONNRESET))
			printf("HUS-01 send errno %d\n", rc.eno);
		ck(rc.eno == ECONNREFUSED || rc.eno == ENOENT ||
		    rc.eno == ENOTCONN || rc.eno == EPIPE ||
		    rc.eno == ECONNRESET,
		    "HUS-01 required: send errno preserved");
		ck(!pending(rc.so),
		    "HUS-01 required: no loopback completion for it");
		ck(rcpfk_send_delete(&rc) == -1,
		    "HUS-01 required: delete fails the same way");
	} else {
		ck(rcpfk_send_add(&rc) == 0 && pending(rc.so),
		    "HUS-01 best-effort: vanished consumer does not fail, "
		    "loopback completion queued");
	}
	rcpfk_clean(&rc);
}

int
main(void)
{
	char dir[] = "/tmp/usbtXXXXXX";
	struct rcpfk_msg rc;
	static const int ok_auth[] = { RCT_ALG_NON_AUTH, RCT_ALG_HMAC_SHA1,
	    RCT_ALG_HMAC_SHA2_256, RCT_ALG_HMAC_SHA2_512, RCT_ALG_AES_XCBC };
	static const int ok_enc[] = { RCT_ALG_AES128_CBC, RCT_ALG_AES256_CBC,
	    RCT_ALG_AES_GCM, RCT_ALG_NULL_ENC, RCT_ALG_CHACHA20_POLY1305,
	    RCT_ALG_AES_CCM16 };
	static const int bad[] = { -1, 0, 9999, RCT_ALG_MODP2048,
	    RCT_ALG_SHA2_256, RCT_ALG_DEFLATE, RCT_ALG_PSK };
	size_t i;
	int all;

	if (rbuf_init(8, 80, 4, 160, 8) != 0)
		return 99;
	plog_setmode(RCT_LOGMODE_NORMAL, NULL, "us_backend_test", 1, 1);
	if (mkdtemp(dir) == NULL)
		return 99;
	chmod(dir, 0700);

	for (all = 1, i = 0; i < sizeof(ok_auth) / sizeof(ok_auth[0]); i++)
		all &= rcpfk_supported_auth(ok_auth[i]) == 1;
	ck(all, "HUS-02 ESP/AH integrity algorithms accepted");
	for (all = 1, i = 0; i < sizeof(ok_enc) / sizeof(ok_enc[0]); i++)
		all &= rcpfk_supported_enc(ok_enc[i]) == 1;
	ck(all, "HUS-02 ESP ciphers accepted");
	for (all = 1, i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		all &= !rcpfk_supported_auth(bad[i]) &&
		    !rcpfk_supported_enc(bad[i]);
	ck(all, "HUS-02 unknown / non-ESP ids refused");
	ck(!rcpfk_supported_enc(RCT_ALG_HMAC_SHA1) &&
	    !rcpfk_supported_auth(RCT_ALG_AES128_CBC),
	    "HUS-02 cipher and integrity sets do not cross");

	unsetenv("RACOON2_DATAPLANE_SOCK");
	setenv("RACOON2_DATAPLANE_REQUIRED", "1", 1);
	memset(&rc, 0, sizeof(rc));
	ck(rcpfk_init(&rc, &no_cb) == -1 && rc.eno == EINVAL,
	    "HUS-01 required without a socket fails init");
	unsetenv("RACOON2_DATAPLANE_REQUIRED");
	memset(&rc, 0, sizeof(rc));
	ck(rcpfk_init(&rc, &no_cb) == 0, "no consumer configured: init ok");
	rcpfk_clean(&rc);

	run(0, dir);
	run(1, dir);
	rmdir(dir);
	printf("us_backend_test: %s\n", fails ? "FAILED" : "OK");
	return fails ? 1 : 0;
}
