/*
 * capprobe: what the daemon's compartment rests on, measured rather than assumed.
 *
 * The daemon's shape is a capability-mode parser and a root doer behind a socketpair, with Casper
 * services for whatever the parser has to ask for after it can no longer open a path. Measured
 * facts, rather than documentation, establish the design:
 *
 *   1. cap_enter(2) works here, and the open(2) that follows fails ECAPMODE.
 *   2. A fixed-shape message crosses a socketpair in capability mode, in both directions, which is
 *      the whole parser-to-doer channel. The peer is forked before entering, because a peer cannot
 *      be started afterwards.
 *   3. A Casper service answers. cap_sysctl is the one that works; cap_pwd does not, and the line
 *      it prints is the record of that.
 *
 * Compile and run as an ordinary user. Privilege is unnecessary. It confines itself.
 *   Build command: `cc` with output `capprobe`, input `capprobe.c`, and libraries
 *   `-lnv -lcasper -lcap_pwd -lcap_sysctl`. Run `./capprobe`.
 */

#include <sys/capsicum.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <libcasper.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <sys/nv.h>
#include <unistd.h>

#include <casper/cap_pwd.h>
#include <casper/cap_sysctl.h>

/* A peer that answers exactly one nvlist request and exits. */
static void
peer(int sock)
{
	nvlist_t *request, *reply;

	request = nvlist_recv(sock, 0);
	if (request == NULL)
		_exit(1);
	nvlist_destroy(request);

	reply = nvlist_create(0);
	nvlist_add_number(reply, "error", 0);
	nvlist_add_string(reply, "answer", "doer");
	_exit(nvlist_send(sock, reply) == 0 ? 0 : 1);
}

static void
round_trip(int sock)
{
	nvlist_t *request, *reply;
	const char *answer;

	request = nvlist_create(0);
	nvlist_add_string(request, "op", "run");
	reply = nvlist_xfer(sock, request, 0);
	if (reply == NULL) {
		printf("nvlist over a socketpair: %s\n", strerror(errno));
		return;
	}
	answer = nvlist_get_string(reply, "answer");
	printf("nvlist over a socketpair: %s\n", answer);
	nvlist_destroy(reply);
}

int
main(void)
{
	cap_channel_t *casper, *pwd, *sysctl;
	struct passwd *passwd;
	size_t length;
	int sys[2], value, mode;

	/* Channels are opened, and the peer is forked, before capability mode. Creation afterwards
	 * is impossible. The services themselves are asked once before entering. That query
	 * starts them. An unconfined process forks them. */
	casper = cap_init();
	pwd = cap_service_open(casper, "system.pwd");
	sysctl = cap_service_open(casper, "system.sysctl");
	if (pwd == NULL || sysctl == NULL) {
		perror("cap_service_open");
		return (1);
	}
	passwd = cap_getpwuid(pwd, getuid());
	printf("cap_pwd before entering: %s\n", passwd != NULL ? passwd->pw_name : strerror(errno));
	length = sizeof(value);
	value = -1;
	if (cap_sysctlbyname(sysctl, "hw.ncpu", &value, &length, NULL, 0) != 0)
		printf("cap_sysctl before entering: %s\n", strerror(errno));
	else
		printf("cap_sysctl before entering: hw.ncpu %d\n", value);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sys) != 0) {
		perror("socketpair");
		return (1);
	}
	if (fork() == 0) {
		close(sys[0]);
		peer(sys[1]);
	}
	close(sys[1]);

	if (cap_enter() != 0) {
		perror("cap_enter");
		return (1);
	}
	if (cap_getmode((u_int *)&mode) != 0 || mode == 0) {
		printf("capability mode: off\n");
		return (1);
	}
	printf("capability mode: on\n");

	if (open("/etc/passwd", O_RDONLY) >= 0)
		printf("open(/etc/passwd): opened\n");
	else
		printf("open(/etc/passwd): %s\n", strerror(errno));

	round_trip(sys[0]);
	wait(NULL);

	value = -1;
	length = sizeof(value);
	if (cap_sysctlbyname(sysctl, "hw.ncpu", &value, &length, NULL, 0) != 0)
		printf("cap_sysctl after entering: %s\n", strerror(errno));
	else
		printf("cap_sysctl after entering: hw.ncpu %d\n", value);

	passwd = cap_getpwuid(pwd, getuid());
	printf("cap_pwd after entering: %s\n", passwd != NULL ? passwd->pw_name : strerror(errno));

	return (0);
}
