/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_EXEC_H
#define NFTMC_EXEC_H

#include <stddef.h>

/*
 * Run argv without a shell, capturing stdout+stderr into a NUL-terminated
 * heap buffer (caller frees with free()). The child is killed with SIGKILL
 * when timeout_ms elapses, so a hung helper can never hold an HTTP worker
 * indefinitely. Output is capped at `cap` bytes (0 selects the 64 KiB
 * default).
 *
 * Returns 0 when the child was started and reaped, -1 on fork/pipe errors.
 * *exit_code receives the child's exit status (-1 when it was killed).
 */
int nftmc_run_capture(char *const argv[], int timeout_ms, size_t cap,
                      char **output, int *exit_code);

#endif
