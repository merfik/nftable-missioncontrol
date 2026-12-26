/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "nftmc_exec.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NFTMC_EXEC_DEFAULT_CAP (64 * 1024)

static double exec_monotonic_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int nftmc_run_capture(char *const argv[], int timeout_ms, size_t cap,
                      char **output, int *exit_code) {
    if (!argv || !argv[0] || !output) return -1;
    *output = NULL;
    if (cap == 0) cap = NFTMC_EXEC_DEFAULT_CAP;
    if (timeout_ms <= 0) timeout_ms = 5000;

    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        if (pipefd[1] > STDERR_FILENO) close(pipefd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);

    double deadline = exec_monotonic_now() + (double)timeout_ms / 1000.0;
    char *data = NULL;
    size_t len = 0, dcap = 0;
    for (;;) {
        struct pollfd pfd = { .fd = pipefd[0], .events = POLLIN };
        int pr = poll(&pfd, 1, 200);
        if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP))) {
            char chunk[4096];
            ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
            if (n == 0) break;
            if (n < 0) { if (errno == EINTR) continue; break; }
            if (len + (size_t)n > cap) n = (ssize_t)(cap - len);
            if (n > 0) {
                if (len + (size_t)n + 1 > dcap) {
                    size_t ncap = dcap ? dcap : 4096;
                    while (ncap < len + (size_t)n + 1) ncap *= 2;
                    char *nd = realloc(data, ncap);
                    if (!nd) break;
                    data = nd;
                    dcap = ncap;
                }
                memcpy(data + len, chunk, (size_t)n);
                len += (size_t)n;
                data[len] = '\0';
            }
            if (len >= cap) break;
        } else if (pr == 0) {
            if (exec_monotonic_now() >= deadline) { kill(pid, SIGKILL); break; }
        } else if (pr < 0 && errno != EINTR) {
            break;
        }
    }
    close(pipefd[0]);

    int status = 0;
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) break;
        if (w < 0) { status = 0; break; }
        if (exec_monotonic_now() >= deadline) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            status = -1;
            break;
        }
        usleep(20000);
    }
    if (exit_code) *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    *output = data ? data : strdup("");
    return *output ? 0 : -1;
}
