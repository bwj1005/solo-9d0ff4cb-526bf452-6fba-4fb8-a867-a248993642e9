/*
 * break_exporter.c - the spectrometer export program, two bundled versions.
 *
 * The same source is compiled twice into the two Linux ELF samples that the
 * "断管试验" (broken-pipe experiment) page lets the operator choose:
 *
 *   make exporter_sigpipe   -> -DEXP_VARIANT=0  (version 1)
 *   make exporter_exit141    -> -DEXP_VARIANT=1  (version 2)
 *
 * Both versions write the *same deterministic byte pattern* into the pipe whose
 * write end is handed to them with --pipe-fd N:
 *
 *   1. the status line "B07 OK\n"                 (exactly 7 bytes);
 *   2. one fixed --backlog-bytes chunk             (default 64 bytes),
 *      which accumulates in the kernel pipe buffer while the ingestion side
 *      is paused;
 *   3. when --control-fd N is given (a pipe read end kept by the harness),
 *      block until the harness releases the cue (one byte or EOF).  This
 *      keeps the pipe backlog at exactly the 64 bytes until the experiment
 *      disconnects the ingestion read end -- there is no timing race;
 *   4. stream further report chunks every --interval-ms (default 100 ms).
 *
 * The two builds differ ONLY in how they react to the broken pipe:
 *
 *   exporter_sigpipe (version 1):
 *       SIGPIPE is forced back to SIG_DFL.  Once the ingestion read end is
 *       closed, the next write() makes the kernel send SIGPIPE and the
 *       process is terminated by signal 13.  wait(2) reports
 *       WIFSIGNALED / WTERMSIG == 13; a shell prints the death and reports
 *       $? == 128 + 13 == 141.
 *
 *   exporter_exit141 (version 2):
 *       SIGPIPE is ignored.  write() fails with EPIPE; the program logs the
 *       failure and calls return 141 itself.  wait(2) reports
 *       WIFEXITED / WEXITSTATUS == 141; a shell also reports $? == 141.
 *
 * So an operator running either version in a terminal sees "141", but the
 * *actual termination status* is different -- the web experiment decodes the
 * real wait status and tells the two apart.
 *
 * Options:
 *   --pipe-fd N          write end of the data pipe (required)
 *   --control-fd N       read end of the cue pipe (optional, staged pause run)
 *   --line TEXT          status line text (default "B07 OK"; '\n' appended)
 *   --backlog-bytes N    size of the staged backlog chunk (default 64)
 *   --chunk-bytes N      size of each streamed report chunk (default 64)
 *   --interval-ms N      delay between streamed chunks (default 100)
 *   --max-chunks N       stop after N streamed chunks, 0 = forever (default)
 *   -h, --help           this help
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef EXP_VARIANT
#define EXP_VARIANT 0 /* 0 = SIGPIPE-killed version, 1 = active exit(141) */
#endif

#define IS_EXIT141 (EXP_VARIANT == 1)

static const char *variant_name(void)
{
    return IS_EXIT141 ? "exporter_exit141" : "exporter_sigpipe";
}

static int parse_int(const char *s, int *out, int max_value)
{
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!s[0] || !end || *end || v < 0 || v > max_value)
        return -1;
    *out = (int)v;
    return 0;
}

static int write_all_fd(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Fill buf with a recognizable payload of exactly len bytes.  The caller
 * guarantees buf has at least len bytes; the prefix is short in practice. */
static void make_payload(char *buf, size_t len, const char *tag, unsigned seq)
{
    if (len == 0)
        return;
    int n = snprintf(buf, len, "B07-%s seq=%06u ", tag, seq);
    if (n < 0) {
        memset(buf, 'X', len);
        return;
    }
    size_t prefix = (size_t)n;
    if (prefix >= len) {
        /* Truncated prefix: snprintf already filled buf with len-1 chars
         * plus a NUL; the payload length is governed by the write() length. */
        return;
    }
    memset(buf + prefix, (int)(tag[0] ? tag[0] : 'X'), len - prefix);
}

/*
 * Version 1 only: make sure a broken pipe really kills us with SIGPIPE even
 * if the parent environment had SIGPIPE ignored or blocked (e.g. spawned from a
 * Python process that did not restore dispositions).  In the normal web flow
 * the kernel kills the process inside the failing write() and this is never
 * reached.
 */
static void die_by_sigpipe(void)
{
    signal(SIGPIPE, SIG_DFL);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    raise(SIGPIPE);
    _exit(13); /* unreachable; 128+13 would be the shell-visible code anyway */
}

int main(int argc, char **argv)
{
    int pipe_fd = -1;
    int control_fd = -1;
    const char *line_text = "B07 OK";
    int backlog_bytes = 64;
    int chunk_bytes = 64;
    int interval_ms = 100;
    int max_chunks = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pipe-fd") && i + 1 < argc) {
            if (parse_int(argv[++i], &pipe_fd, 1 << 20) != 0) {
                fprintf(stderr, "%s: bad --pipe-fd\n", variant_name());
                return 2;
            }
        } else if (!strcmp(argv[i], "--control-fd") && i + 1 < argc) {
            if (parse_int(argv[++i], &control_fd, 1 << 20) != 0) {
                fprintf(stderr, "%s: bad --control-fd\n", variant_name());
                return 2;
            }
        } else if (!strcmp(argv[i], "--line") && i + 1 < argc) {
            line_text = argv[++i];
        } else if (!strcmp(argv[i], "--backlog-bytes") && i + 1 < argc) {
            if (parse_int(argv[++i], &backlog_bytes, 1 << 20) != 0
                || backlog_bytes < 1) {
                fprintf(stderr, "%s: bad --backlog-bytes\n", variant_name());
                return 2;
            }
        } else if (!strcmp(argv[i], "--chunk-bytes") && i + 1 < argc) {
            if (parse_int(argv[++i], &chunk_bytes, 1 << 20) != 0
                || chunk_bytes < 1) {
                fprintf(stderr, "%s: bad --chunk-bytes\n", variant_name());
                return 2;
            }
        } else if (!strcmp(argv[i], "--interval-ms") && i + 1 < argc) {
            if (parse_int(argv[++i], &interval_ms, 60000) != 0) {
                fprintf(stderr, "%s: bad --interval-ms\n", variant_name());
                return 2;
            }
        } else if (!strcmp(argv[i], "--max-chunks") && i + 1 < argc) {
            if (parse_int(argv[++i], &max_chunks, 1000000) != 0) {
                fprintf(stderr, "%s: bad --max-chunks\n", variant_name());
                return 2;
            }
        } else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            fprintf(stderr,
                    "usage: %s --pipe-fd N [--control-fd N] [--line TEXT]"
                    " [--backlog-bytes N] [--chunk-bytes N]"
                    " [--interval-ms N] [--max-chunks N]\n",
                    argv[0]);
            return 0;
        } else {
            fprintf(stderr, "%s: unknown argument %s\n", variant_name(),
                    argv[i]);
            return 2;
        }
    }

    if (pipe_fd < 0) {
        fprintf(stderr, "%s: --pipe-fd is required\n", variant_name());
        return 2;
    }

    /* The only behavioral difference between the two versions. */
    if (IS_EXIT141)
        signal(SIGPIPE, SIG_IGN);
    else
        signal(SIGPIPE, SIG_DFL);

    size_t line_len = strlen(line_text);
    char *line = malloc(line_len + 2);
    if (!line)
        return 2;
    memcpy(line, line_text, line_len);
    if (line_len == 0 || line[line_len - 1] != '\n')
        line[line_len++] = '\n';
    line[line_len] = '\0';

    if (write_all_fd(pipe_fd, line, line_len) != 0) {
        dprintf(2, "[%s] status line write failed: %s (%d)\n",
                variant_name(), strerror(errno), errno);
        free(line);
        return IS_EXIT141 ? (errno == EPIPE ? 141 : 1) : 1;
    }
    dprintf(2, "[%s] wrote status line %zu bytes (\"%s\")\n",
            variant_name(), line_len, line);
    free(line);

    size_t blob_len = (size_t)(backlog_bytes > chunk_bytes
                                   ? backlog_bytes
                                   : chunk_bytes);
    char *blob = malloc(blob_len);
    if (!blob)
        return 2;

    /* Stage the fixed backlog chunk: this is the 64 unread bytes. */
    make_payload(blob, (size_t)backlog_bytes, "BACKLOG", 0);
    if (write_all_fd(pipe_fd, blob, (size_t)backlog_bytes) != 0) {
        int saved = errno;
        dprintf(2, "[%s] backlog chunk write failed: %s (%d)\n",
                variant_name(), strerror(saved), saved);
        free(blob);
        if (IS_EXIT141 && saved == EPIPE) {
            dprintf(2, "[%s] broken pipe detected on backlog; "
                       "active exit(141)\n", variant_name());
            return 141;
        }
        if (!IS_EXIT141)
            die_by_sigpipe();
        return 1;
    }
    dprintf(2, "[%s] staged backlog chunk %d bytes in pipe\n",
            variant_name(), backlog_bytes);

    if (control_fd >= 0) {
        char cue = 0;
        ssize_t r = read(control_fd, &cue, 1);
        dprintf(2, "[%s] harness cue released (read=%zd); streaming reports\n",
                variant_name(), r);
        if (r < 0)
            dprintf(2, "[%s] cue read error: %s (%d)\n", variant_name(),
                    strerror(errno), errno);
    } else {
        dprintf(2, "[%s] streaming report chunks every %d ms\n",
                variant_name(), interval_ms);
    }

    for (int seq = 1; max_chunks == 0 || seq <= max_chunks; seq++) {
        make_payload(blob, (size_t)chunk_bytes, "REPORT", (unsigned)seq);
        if (write_all_fd(pipe_fd, blob, (size_t)chunk_bytes) != 0) {
            int saved = errno;
            dprintf(2, "[%s] report chunk %d write failed: %s (%d)\n",
                    variant_name(), seq, strerror(saved), saved);
            if (IS_EXIT141) {
                if (saved == EPIPE) {
                    dprintf(2, "[%s] ingestion gone (EPIPE); program exits "
                               "with status 141 by itself\n",
                            variant_name());
                    free(blob);
                    return 141;
                }
                free(blob);
                return 1;
            }
            /* Version 1 should have been killed by SIGPIPE inside write(). */
            die_by_sigpipe();
        }
        if (interval_ms > 0)
            usleep((useconds_t)interval_ms * 1000U);
    }

    dprintf(2, "[%s] wrote %d report chunks and reached --max-chunks; exit 0\n",
            variant_name(), max_chunks);
    free(blob);
    return 0;
}
