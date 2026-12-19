/*
 * What a process descriptor does, measured rather than assumed.
 *
 * The doer has to supervise the command the daemon runs in a jail. It needs an identifier that
 * involves no pid. It needs to stop the command and everything it started. It still needs the
 * exit status. Candidates: a process descriptor from pdfork(2), and a process group under an
 * ordinary fork. Questions below choose between them.
 *
 * Run it unprivileged. It prints one line per question and a summary.
 *
 *     Build with `cc`, output `/tmp/procprobe`, input `lab/procprobe.c`. Then run it.
 */

#include <sys/types.h>
#include <sys/wait.h>
#include <sys/procdesc.h>
#include <sys/procctl.h>

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int passed, failed;

static void
check(const char *what, int ok, const char *detail)
{
	printf("%s  %s%s%s\n", ok ? "ok  " : "FAIL", what,
	    detail != NULL ? ": " : "", detail != NULL ? detail : "");
	if (ok)
		passed++;
	else
		failed++;
}

/* Whether a pid still exists. */
static int
alive(pid_t pid)
{
	return (kill(pid, 0) == 0 || errno != ESRCH);
}

/* Read a pid the other end of a pipe reported, waiting up to a second for it. */
static pid_t
read_pid(int fd)
{
	pid_t pid = -1;
	ssize_t got = read(fd, &pid, sizeof(pid));

	return (got == (ssize_t)sizeof(pid) ? pid : -1);
}

/*
 * The status on the other side of a descriptor. The daemon reports it to the client. A child
 * under a process descriptor does not raise SIGCHLD, so this asks how the status is collected.
 */
static void
the_exit_status_of_a_process_descriptor(void)
{
	int pd = -1, status = 0;
	pid_t pid, from_pd = -1;
	char detail[128];

	pid = pdfork(&pd, 0);
	if (pid < 0) {
		check("pdfork returns a process descriptor", 0, strerror(errno));
		return;
	}
	if (pid == 0)
		_exit(7);
	check("pdfork returns a process descriptor", pd >= 0, NULL);
	check("pdgetpid names the child", pdgetpid(pd, &from_pd) == 0 && from_pd == pid,
	    from_pd == pid ? NULL : "a different pid");
	alive(pid);
	if (wait4(pid, &status, 0, NULL) < 0) {
		snprintf(detail, sizeof(detail), "wait4: %s", strerror(errno));
		check("wait4 reaps a process descriptor's child", 0, detail);
	} else {
		snprintf(detail, sizeof(detail), "status %d",
		    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		check("wait4 reaps a process descriptor's child",
		    WIFEXITED(status) && WEXITSTATUS(status) == 7, detail);
	}
	close(pd);

	pid = pdfork(&pd, 0);
	if (pid == 0)
		_exit(9);
	errno = 0;
	int waited = pdwait(pd, &status, WEXITED, NULL, NULL);
	if (waited != 0) {
		snprintf(detail, sizeof(detail), "pdwait: %s", strerror(errno));
		check("pdwait reports the status too", 0, detail);
	} else {
		snprintf(detail, sizeof(detail), "status %d",
		    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		check("pdwait reports the status too",
		    WIFEXITED(status) && WEXITSTATUS(status) == 9, detail);
	}
	close(pd);
}

/*
 * Closing the descriptor. That is what happens to the daemon's commands if the daemon exits.
 */
static void
closing_the_descriptor_stops_the_child(void)
{
	int pd = -1, reported[2];
	pid_t pid, grandchild;

	if (pipe(reported) != 0) {
		check("closing the descriptor stops the child", 0, strerror(errno));
		return;
	}
	pid = pdfork(&pd, 0);
	if (pid < 0) {
		check("closing the descriptor stops the child", 0, strerror(errno));
		return;
	}
	if (pid == 0) {
		/* A command that starts something of its own, which is the ordinary case for a shell. */
		grandchild = fork();
		if (grandchild == 0) {
			pause();
			_exit(0);
		}
		write(reported[1], &grandchild, sizeof(grandchild));
		pause();
		_exit(0);
	}
	close(reported[1]);
	grandchild = read_pid(reported[0]);
	close(reported[0]);

	close(pd);
	usleep(300000);
	check("closing the descriptor stops the child", !alive(pid), NULL);
	/*
	 * Reported rather than checked: closing a process descriptor does not affect what the child
	 * started. That is the measurement this probe exists for. The daemon signals the command's
	 * process group instead, because a descriptor buys it nothing here.
	 */
	printf("note  what the child started is %s when the descriptor closes\n",
	    alive(grandchild) ? "still running" : "stopped");
	if (alive(grandchild))
		kill(grandchild, SIGKILL);
}

/* A group under a process descriptor, which is how the daemon stops a command today. */
static void
a_group_under_a_process_descriptor(void)
{
	int pd = -1, reported[2];
	pid_t pid, grandchild;
	char detail[128];

	if (pipe(reported) != 0) {
		check("kill(-pid) reaches a process descriptor's group", 0, strerror(errno));
		return;
	}
	pid = pdfork(&pd, 0);
	if (pid < 0) {
		check("kill(-pid) reaches a process descriptor's group", 0, strerror(errno));
		return;
	}
	if (pid == 0) {
		setpgid(0, 0);
		grandchild = fork();
		if (grandchild == 0) {
			pause();
			_exit(0);
		}
		write(reported[1], &grandchild, sizeof(grandchild));
		pause();
		_exit(0);
	}
	close(reported[1]);
	grandchild = read_pid(reported[0]);
	close(reported[0]);

	int code = kill(-pid, SIGKILL);
	if (code != 0)
		snprintf(detail, sizeof(detail), "%s", strerror(errno));
	check("kill(-pid) reaches a process descriptor's group", code == 0,
	    code == 0 ? NULL : detail);
	usleep(300000);
	/* A killed child is a zombie until its status is collected, and a zombie still answers
	 * kill(pid, 0), so the leader is confirmed by reaping it rather than by asking after it. */
	int status = 0;
	int reaped = (wait4(pid, &status, WNOHANG, NULL) == pid && WIFSIGNALED(status) &&
	    WTERMSIG(status) == SIGKILL);
	check("the leader is dead once its status is collected", reaped, NULL);
	check("the group is gone after the kill", !alive(grandchild), NULL);
	close(pd);
}

/*
 * A death signal the child arranges for itself, which is the cheap way to make a crashed daemon
 * take its commands with it.
 */
static void
a_death_signal_from_the_child(void)
{
	int reported[2], handshake[2];
	pid_t middle, child;

	if (pipe(reported) != 0 || pipe(handshake) != 0) {
		check("a death signal reaches the command", 0, strerror(errno));
		return;
	}
	middle = fork();
	if (middle < 0) {
		check("a death signal reaches the command", 0, strerror(errno));
		return;
	}
	if (middle == 0) {
		child = fork();
		if (child == 0) {
			int value = SIGKILL;
			struct { pid_t child, grandchild; } pids;

			if (procctl(P_PID, getpid(), PROC_PDEATHSIG_CTL, &value) != 0)
				_exit(70);
			pids.child = getpid();
			pids.grandchild = fork();
			if (pids.grandchild == 0) {
				pause();
				_exit(0);
			}
			write(reported[1], &pids, sizeof(pids));
			/* Let the middle process go away, which is what the death signal waits for. */
			read(handshake[0], &value, 1);
			pause();
			_exit(0);
		}
		close(reported[1]);
		close(handshake[0]);
		usleep(500000);
		_exit(0);
	}
	close(reported[1]);
	close(handshake[1]);
	struct { pid_t child, grandchild; } pids = { 0, 0 };
	if (read(reported[0], &pids, sizeof(pids)) != (ssize_t)sizeof(pids)) {
		check("a death signal reaches the command", 0, "no pids reported");
		waitpid(middle, NULL, 0);
		return;
	}
	close(reported[0]);
	/* The child has reported and is paused. Let it and the middle process run on. */
	waitpid(middle, NULL, 0);
	usleep(300000);
	check("a death signal reaches the command", !alive(pids.child), NULL);
	check("a death signal leaves what the command started alone",
	    alive(pids.grandchild), NULL);
	if (alive(pids.grandchild))
		kill(pids.grandchild, SIGKILL);
}

int
main(void)
{
	the_exit_status_of_a_process_descriptor();
	closing_the_descriptor_stops_the_child();
	a_group_under_a_process_descriptor();
	a_death_signal_from_the_child();

	printf("\nprocprobe: %d passed, %d failed\n", passed, failed);
	return (failed == 0 ? 0 : 1);
}
