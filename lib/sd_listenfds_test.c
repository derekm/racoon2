/*
 * sd_listenfds_test - SA-01/N4 pin for lib/sd_listenfds.c.
 *
 * rc_parse_act_meta(): strict decimal only; *valp untouched on every
 * rejection.  rc_listenfds(): end to end via LISTEN_PID/LISTEN_FDS in a
 * forked child per case (the result is cached per process).
 * SA-02..05 (HERMES_SOCKET_ACTIVATION_SOURCE_NOTES): each child closes
 * fds 3.., places real sockets there (wildcard/exact/other-port UDP,
 * listening and non-listening TCP and unix), and checks close-on-exec,
 * role matching (exact address over wildcard, never another address,
 * stream sockets must listen, unix path preference), errno on no match,
 * F_SETFD failure (--wrap=fcntl) and the one-shot / fork cache.
 * Extensionless test -> the sample-wrapper LOG_COMPILER runs it
 * with no arguments (TW-01).
 */
#include "config.h"
#include <sys/types.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include "sd_listenfds.h"

/* SA-02 fault injection: fail F_SETFD for one descriptor */
static int setfd_fail_fd = -1;

int __real_fcntl(int, int, ...);
int
__wrap_fcntl(int fd, int cmd, ...)
{
	va_list ap;
	long arg;

	va_start(ap, cmd);
	arg = va_arg(ap, long);
	va_end(ap);
	if (cmd == F_SETFD && fd == setfd_fail_fd) {
		errno = EPERM;
		return -1;
	}
	return __real_fcntl(fd, cmd, arg);
}
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 28)
int __real_fcntl64(int, int, ...);
int
__wrap_fcntl64(int fd, int cmd, ...)
{
	va_list ap;
	long arg;

	va_start(ap, cmd);
	arg = va_arg(ap, long);
	va_end(ap);
	if (cmd == F_SETFD && fd == setfd_fail_fd) {
		errno = EPERM;
		return -1;
	}
	return __real_fcntl64(fd, cmd, arg);
}
#endif
#endif

static int fails;

static void
chk(const char *name, int got, int want)
{
	printf("%-44s got=%d want=%d %s\n", name, got, want,
	    got == want ? "ok" : "FAIL");
	if (got != want)
		fails++;
}

static void
parse(const char *in, int want_rc, int want_val)
{
	int v = -12345;
	int rc = rc_parse_act_meta(in, &v);
	char name[96];

	snprintf(name, sizeof(name), "parse \"%s\" rc", in ? in : "(null)");
	chk(name, rc, want_rc);
	snprintf(name, sizeof(name), "parse \"%s\" val", in ? in : "(null)");
	chk(name, v, want_rc ? want_val : -12345);
}

/* run rc_listenfds() in a child with the given env; return its result */
static int
listenfds_with(const char *pid, const char *fds)
{
	pid_t c;
	int st;

	c = fork();
	if (c < 0)
		exit(2);
	if (c == 0) {
		char buf[32];

		if (pid && strcmp(pid, "SELF") == 0) {
			snprintf(buf, sizeof(buf), "%ld", (long)getpid());
			pid = buf;
		}
		if (pid)
			setenv("LISTEN_PID", pid, 1);
		else
			unsetenv("LISTEN_PID");
		if (fds)
			setenv("LISTEN_FDS", fds, 1);
		else
			unsetenv("LISTEN_FDS");
		_exit(rc_listenfds());
	}
	if (waitpid(c, &st, 0) != c || !WIFEXITED(st))
		return -1;
	return WEXITSTATUS(st);
}

/* ---- SA-02..05: role matching, close-on-exec, errno, one-shot ---- */

static void
place(int fd, int want)
{
	if (fd != want) {
		if (dup2(fd, want) < 0)
			_exit(90);
		close(fd);
	}
}

static int
udp4(const char *a, int port, int want)
{
	struct sockaddr_in s;
	int fd = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
	socklen_t l = sizeof(s);

	if (fd < 0)
		_exit(91);
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
	setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
	memset(&s, 0, sizeof(s));
	s.sin_family = AF_INET;
#ifdef HAVE_SA_LEN
	s.sin_len = sizeof(s);
#endif
	s.sin_port = htons(port);
	inet_pton(AF_INET, a, &s.sin_addr);
	if (bind(fd, (struct sockaddr *)&s, sizeof(s)) < 0)
		_exit(92);
	getsockname(fd, (struct sockaddr *)&s, &l);
	place(fd, want);
	return ntohs(s.sin_port);
}

static int
tcp4(int listening, int want)
{
	struct sockaddr_in s;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	socklen_t l = sizeof(s);

	if (fd < 0)
		_exit(93);
	memset(&s, 0, sizeof(s));
	s.sin_family = AF_INET;
#ifdef HAVE_SA_LEN
	s.sin_len = sizeof(s);
#endif
	inet_pton(AF_INET, "127.0.0.1", &s.sin_addr);
	if (bind(fd, (struct sockaddr *)&s, sizeof(s)) < 0 ||
	    (listening && listen(fd, 1) < 0))
		_exit(94);
	getsockname(fd, (struct sockaddr *)&s, &l);
	place(fd, want);
	return ntohs(s.sin_port);
}

static void
unix_stream(const char *path, int listening, int want)
{
	struct sockaddr_un s;
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0)
		_exit(95);
	memset(&s, 0, sizeof(s));
	s.sun_family = AF_UNIX;
	snprintf(s.sun_path, sizeof(s.sun_path), "%s", path);
	unlink(path);
	if (bind(fd, (struct sockaddr *)&s, sizeof(s)) < 0 ||
	    (listening && listen(fd, 1) < 0))
		_exit(96);
	place(fd, want);
}

static struct sockaddr *
in4(struct sockaddr_in *s, const char *a, int port)
{
	memset(s, 0, sizeof(*s));
	s->sin_family = AF_INET;
#ifdef HAVE_SA_LEN
	s->sin_len = sizeof(*s);
#endif
	s->sin_port = htons(port);
	inet_pton(AF_INET, a, &s->sin_addr);
	return (struct sockaddr *)s;
}

static void
activate(int n)
{
	char b[32];

	snprintf(b, sizeof(b), "%ld", (long)getpid());
	setenv("LISTEN_PID", b, 1);
	snprintf(b, sizeof(b), "%d", n);
	setenv("LISTEN_FDS", b, 1);
}

static void
closefds(void)
{
	int fd;

	for (fd = 3; fd < 64; fd++)
		close(fd);
}

/* run fn in a child; its exit status is its failure count */
static void
in_child(const char *name, void (*fn)(void))
{
	pid_t c = fork();
	int st;

	if (c < 0)
		exit(2);
	if (c == 0) {
		fails = 0;		/* count only this child's failures */
		closefds();
		fn();
		fflush(stdout);
		_exit(fails > 250 ? 250 : fails);
	}
	if (waitpid(c, &st, 0) != c || !WIFEXITED(st)) {
		printf("%s: child died\n", name);
		fails++;
		return;
	}
	if (WEXITSTATUS(st) >= 90 && WEXITSTATUS(st) < 100)
		printf("%s: fixture setup failed (%d) FAIL\n", name,
		    WEXITSTATUS(st));
	fails += WEXITSTATUS(st);
}

static char upath[2][64];

static void
child_roles(void)
{
	struct sockaddr_in w;
	struct sockaddr_un u;
	int P, Q, Rn, R, i, fl;

	P = udp4("0.0.0.0", 0, 3);		/* fd 3 wildcard :P */
	udp4("127.0.0.1", P, 4);		/* fd 4 exact    :P */
	Q = udp4("127.0.0.1", 0, 5);		/* fd 5 exact    :Q */
	Rn = tcp4(0, 6);			/* fd 6 tcp, not listening */
	R = tcp4(1, 7);				/* fd 7 tcp, listening */
	unix_stream(upath[0], 0, 8);		/* fd 8 unix, not listening */
	unix_stream(upath[1], 1, 9);		/* fd 9 unix, listening */
	activate(7);

	chk("SA-04 listenfds 7", rc_listenfds(), 7);
	for (i = 3; i < 10; i++) {
		fl = fcntl(i, F_GETFD);
		chk("SA-02 activation fd close-on-exec",
		    fl >= 0 && (fl & FD_CLOEXEC), 1);
	}
	/* a different specific address on the same port is never taken */
	errno = EBADF;
	chk("SA-03 other address :Q -> none",
	    rc_take_listenfd_addr(in4(&w, "192.0.2.9", Q), SOCK_DGRAM), -1);
	chk("SA-05 none -> errno ENOENT (not stale EBADF)", errno, ENOENT);
	/* exact address preferred over an earlier wildcard */
	errno = EBADF;
	chk("SA-03 127.0.0.1:P -> exact fd 4",
	    rc_take_listenfd_addr(in4(&w, "127.0.0.1", P), SOCK_DGRAM), 4);
	chk("SA-05 success keeps caller errno", errno, EBADF);
	chk("SA-03 127.0.0.1:P again -> wildcard fd 3",
	    rc_take_listenfd_addr(in4(&w, "127.0.0.1", P), SOCK_DGRAM), 3);
	chk("SA-04 taken fds stay taken",
	    rc_take_listenfd_addr(in4(&w, "127.0.0.1", P), SOCK_DGRAM), -1);
	chk("SA-03 wrong type for :Q -> none",
	    rc_take_listenfd_addr(in4(&w, "127.0.0.1", Q), SOCK_STREAM), -1);
	chk("SA-03 wildcard want vs specific socket -> none",
	    rc_take_listenfd_addr(in4(&w, "0.0.0.0", Q), SOCK_DGRAM), -1);
	chk("SA-03 127.0.0.1:Q -> fd 5",
	    rc_take_listenfd_addr(in4(&w, "127.0.0.1", Q), SOCK_DGRAM), 5);
	chk("SA-03 non-listening tcp refused",
	    rc_take_listenfd(AF_INET, SOCK_STREAM, Rn), -1);
	chk("SA-03 listening tcp taken",
	    rc_take_listenfd(AF_INET, SOCK_STREAM, R), 7);
	/* unix: other path falls back to the listening socket only */
	memset(&u, 0, sizeof(u));
	u.sun_family = AF_UNIX;
	snprintf(u.sun_path, sizeof(u.sun_path), "/var/run/racoon2/spmif");
	chk("SA-03 unix other path -> listening fd 9",
	    rc_take_listenfd_addr((struct sockaddr *)&u, SOCK_STREAM), 9);
	chk("SA-03 unix non-listening never taken",
	    rc_take_listenfd(AF_UNIX, SOCK_STREAM, 0), -1);
	chk("SA-05 NULL want -> -1",
	    rc_take_listenfd_addr(NULL, SOCK_DGRAM), -1);
	/* SA-04 one-shot: environment changes after discovery are ignored */
	unsetenv("LISTEN_FDS");
	chk("SA-04 cached count after env cleared", rc_listenfds(), 7);
}

static void
child_exact_unix(void)
{
	struct sockaddr_un u;

	unix_stream(upath[1], 1, 3);
	unix_stream(upath[0], 1, 4);
	activate(2);
	memset(&u, 0, sizeof(u));
	u.sun_family = AF_UNIX;
	snprintf(u.sun_path, sizeof(u.sun_path), "%s", upath[0]);
	chk("SA-03 unix same path preferred (fd 4)",
	    rc_take_listenfd_addr((struct sockaddr *)&u, SOCK_STREAM), 4);
}

static void
child_setfd_fail(void)
{
	struct sockaddr_in w;
	int P;

	P = udp4("0.0.0.0", 0, 3);
	udp4("127.0.0.1", P, 4);
	setfd_fail_fd = 4;
	activate(2);
	chk("SA-02 count unaffected by F_SETFD failure", rc_listenfds(), 2);
	chk("SA-02 fd without CLOEXEC never adopted (wildcard fd 3)",
	    rc_take_listenfd_addr(in4(&w, "127.0.0.1", P), SOCK_DGRAM), 3);
	chk("SA-02 ... and not later either",
	    rc_take_listenfd_addr(in4(&w, "127.0.0.1", P), SOCK_DGRAM), -1);
}

static void
child_closed_slot(void)
{
	activate(3);			/* fds 3..5 advertised, none open */
	chk("SA-02 closed slots: count 3", rc_listenfds(), 3);
	errno = 0;
	chk("SA-05 closed slots -> none",
	    rc_take_listenfd(0, SOCK_DGRAM, 0), -1);
	chk("SA-05 closed slots -> ENOENT", errno, ENOENT);
}

static void
child_fork_cached(void)
{
	pid_t c;
	int st;

	udp4("127.0.0.1", 0, 3);
	activate(1);
	chk("SA-04 parent discovers 1", rc_listenfds(), 1);
	c = fork();
	if (c == 0)
		_exit(rc_listenfds());	/* LISTEN_PID is not ours: cached */
	waitpid(c, &st, 0);
	chk("SA-04 forked child keeps the cached count",
	    WIFEXITED(st) ? WEXITSTATUS(st) : -1, 1);
}

static void
test_roles(void)
{
	char d[] = "/tmp/sdlfXXXXXX";

	if (mkdtemp(d) == NULL)
		exit(2);
	snprintf(upath[0], sizeof(upath[0]), "%s/a", d);
	snprintf(upath[1], sizeof(upath[1]), "%s/b", d);
	in_child("roles", child_roles);
	in_child("exact unix", child_exact_unix);
	in_child("setfd fail", child_setfd_fail);
	in_child("closed slots", child_closed_slot);
	in_child("fork cached", child_fork_cached);
	unlink(upath[0]);
	unlink(upath[1]);
	rmdir(d);
}

int
main(void)
{
	parse("0", 1, 0);
	parse("3", 1, 3);
	parse("2147483647", 1, 2147483647);
	parse("2147483648", 0, 0);
	parse("99999999999999999999", 0, 0);
	parse("-1", 0, 0);
	parse("+3", 0, 0);
	parse(" 3", 0, 0);
	parse("3 ", 0, 0);
	parse("3junk", 0, 0);
	parse("0x10", 0, 0);
	parse("", 0, 0);
	parse(NULL, 0, 0);
	chk("parse NULL valp", rc_parse_act_meta("3", NULL), 0);

	chk("listenfds pid=self fds=2", listenfds_with("SELF", "2"), 2);
	chk("listenfds pid=self fds=40 (clamp 16)",
	    listenfds_with("SELF", "40"), 16);
	chk("listenfds pid=self fds=\"+2\"", listenfds_with("SELF", "+2"), 0);
	chk("listenfds pid=self fds=\" 2\"", listenfds_with("SELF", " 2"), 0);
	chk("listenfds pid=self fds=0", listenfds_with("SELF", "0"), 0);
	chk("listenfds pid=1 fds=2", listenfds_with("1", "2"), 0);
	chk("listenfds no env", listenfds_with(NULL, NULL), 0);
	test_roles();

	printf("SD_LISTENFDS_TEST_FAILS=%d\n", fails);
	return fails ? 1 : 0;
}
