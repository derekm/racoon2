#!/bin/sh
# Automake LOG_COMPILER for lib (HERMES_SAMPLE_TEST_WRAPPER TW-01..03).
#
# Only lib/sample needs an argument: it takes a config file, and the harness
# runs tests with none.  The config path comes from AM_TESTS_ENVIRONMENT
# (R2_SAMPLE_CONF, abs_srcdir so VPATH builds work).  Every other test is
# exec'd unchanged with exactly the arguments the harness gave it.
#
# Dispatch is on the basename the parallel harness passes: "sample" (or
# "sample$(EXEEXT)"), with or without a directory part.
#
# With ENABLE_SECURE the parser only opens a config file owned by the
# running uid (rc_safefile).  A checkout owned by another user (e.g. synced
# into a BSD VM and tested as root) would make 'sample' fail for a reason
# unrelated to the code under test, so parse a private copy owned by us.
#
# Setup failures (no program, missing config) exit 99, the harness's hard
# error, so they never read as a pass or a skip; the program's own exit
# status (including 77 = skip) is passed through unchanged.
if [ $# -lt 1 ] || [ -z "$1" ]; then
	echo "sample-wrapper: no test program given" >&2
	exit 99
fi
case ${1##*/} in
sample|sample.exe)
	;;
*)
	exec "$@"
	;;
esac
if [ -z "${R2_SAMPLE_CONF-}" ]; then
	echo "sample-wrapper: R2_SAMPLE_CONF is not set (harness setup error)" >&2
	exit 99
fi
if [ ! -r "$R2_SAMPLE_CONF" ] || [ ! -f "$R2_SAMPLE_CONF" ]; then
	echo "sample-wrapper: cannot read R2_SAMPLE_CONF=$R2_SAMPLE_CONF" >&2
	exit 99
fi
conf=$(mktemp "${TMPDIR:-/tmp}/r2-sample.XXXXXX") || exit 99
if ! cat "$R2_SAMPLE_CONF" > "$conf"; then
	echo "sample-wrapper: cannot copy $R2_SAMPLE_CONF" >&2
	rm -f "$conf"
	exit 99
fi
prog=$1
shift
# extra arguments (sample's optional selector_index) follow the config
"$prog" "$conf" "$@"
rc=$?
rm -f "$conf"
exit $rc
