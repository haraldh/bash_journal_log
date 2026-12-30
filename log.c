/*-*- Mode: C; c-basic-offset: 8; indent-tabs-mode: nil -*-*/

/***
    This file is part of systemd.

    Copyright 2010 Lennart Poettering

    systemd is free software; you can redistribute it and/or modify it
    under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation; either version 2.1 of the License, or
    (at your option) any later version.

    systemd is distributed in the hope that it will be useful, but
    WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with systemd; If not, see <http://www.gnu.org/licenses/>.
***/

#define _GNU_SOURCE 1
#include <config.h>
#include <sys/types.h>
#include <shell.h>
#include <builtins.h>
#include <builtins/common.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#ifndef JOURNAL_PATH
#define JOURNAL_PATH "/run/systemd/journal/socket"
#endif

enum target { CONSOLE, PREFIXED, JOURNAL, JOURNAL_KMSG, SYSLOG, SYSLOG_KMSG,
              KMSG, AUTO, SAFE, TARGET_NULL };
static const char *const targets[] = {
        "console", "console-prefixed", "journal", "journal-or-kmsg",
        "syslog", "syslog-or-kmsg", "kmsg", "auto", "safe", "null", NULL
};
static const char *const levels[] = {
        "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", NULL
};

struct settings {
        char name[256];
        int target, level, color, location;
};
static struct settings config = { .name = "bash", .level = LOG_INFO };

static const char *value(const char *key)
{
        const char *s = get_string_value(key);
        return s ? s : "";
}

static int lookup(const char *s, const char *const *table)
{
        for (int i = 0; table[i]; i++)
                if (!strcmp(s, table[i]))
                        return i;
        return -1;
}

static int boolean(const char *s)
{
        if (!*s || !strcmp(s,"0") || !strcasecmp(s,"no") ||
            !strcasecmp(s,"false") || !strcasecmp(s,"off"))
                return 0;
        if (!strcmp(s,"1") || !strcasecmp(s,"yes") ||
            !strcasecmp(s,"true") || !strcasecmp(s,"on"))
                return 1;
        return -1;
}

static int open_log(WORD_LIST *args)
{
        struct settings next = { .level = LOG_INFO };
        if (args && args->next && args->next->next) {
                builtin_usage();
                return 2;
        }
        const char *name = args ? args->word->word : value("BASH_SOURCE");
        if (!args) {
                const char *slash = strrchr(name, '/');
                if (slash) name = slash + 1;
                if (!*name) name = "bash";
        }
        if (!*name || strlen(name) >= sizeof next.name || strpbrk(name, "\r\n")) {
                builtin_error("invalid identifier (expected 1-255 bytes without CR or LF)");
                return 2;
        }
        strcpy(next.name, name);
        const char *target = args && args->next ? args->next->word->word : value("BASH_LOG_TARGET");
        next.target = lookup(*target ? target : "journal", targets);
        const char *level = value("BASH_LOG_LEVEL");
        if (*level)
                next.level = level[0] >= '0' && level[0] <= '7' && !level[1]
                        ? level[0] - '0' : lookup(level, levels);
        next.color = boolean(value("BASH_LOG_COLOR"));
        next.location = boolean(value("BASH_LOG_LOCATION"));
        if (next.target < 0 || next.level < 0 || next.color < 0 || next.location < 0) {
                builtin_error("invalid target, level, color or location");
                return 2;
        }
        config = next;
        return 0;
}

static int close_log(WORD_LIST *args)
{
        if (args) {
                builtin_usage();
                return 2;
        }
        config = (struct settings){ .name = "bash", .level = LOG_INFO };
        return 0;
}

/* Open per record so shell redirections and daemon restarts cannot leave
 * a cached descriptor pointing at an unrelated file. */
static int datagram(const char *path, const char *data)
{
        struct sockaddr_un addr = { .sun_family = AF_UNIX };
        if (strlen(path) >= sizeof addr.sun_path)
                return -1;
        strcpy(addr.sun_path, path);
        int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        ssize_t n = sendto(fd, data, strlen(data), MSG_NOSIGNAL,
                           (struct sockaddr *)&addr, sizeof addr);
        close(fd);
        return n < 0 ? -1 : 0;
}

static int emit(int level, const char *msg)
{
        int target = config.target;
        int pri = LOG_DAEMON | level;
        char *data;
        const char *file = value("BASH_SOURCE");
        const char *func = value("FUNCNAME");
        const char *line = value("LINENO");
        if (strpbrk(file, "\r\n")) file = "";
        if (strpbrk(func, "\r\n")) func = "";
        if (line[strspn(line, "0123456789")]) line = "";
        if ((target == AUTO || target == SAFE) && isatty(2))
                target = CONSOLE;

        if (target == JOURNAL || target == JOURNAL_KMSG || target == AUTO) {
                if (asprintf(&data, "PRIORITY=%d\nSYSLOG_FACILITY=%d\nSYSLOG_IDENTIFIER=%s\n"
                             "CODE_FILE=%s\nCODE_LINE=%s\nCODE_FUNCTION=%s\nMESSAGE=%s\n",
                             level, LOG_FAC(pri), config.name, file, line, func, msg) < 0)
                        return 1;
                int rc = datagram(JOURNAL_PATH, data);
                free(data);
                if (!rc) return 0;
        }
        if (target == SYSLOG || target == SYSLOG_KMSG) {
                if (asprintf(&data, "<%d>%s[%ld]: %s", pri, config.name, (long)getpid(), msg) < 0)
                        return 1;
                int rc = datagram("/dev/log", data);
                free(data);
                if (!rc) return 0;
        }
        if (target == KMSG || target == JOURNAL_KMSG || target == SYSLOG_KMSG ||
            target == AUTO || target == SAFE) {
                int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC | O_NONBLOCK);
                if (fd >= 0) {
                        int rc = dprintf(fd, "<%d>%s[%ld]: %s\n", pri, config.name, (long)getpid(), msg);
                        close(fd);
                        if (rc >= 0) return 0;
                }
        }
        char prefix[16] = "";
        if (target == PREFIXED) snprintf(prefix, sizeof prefix, "<%d>", pri);
        int color = config.color && level <= LOG_ERR;
        return dprintf(2, "%s%s%s%s%s%s%s%s%s\n", prefix,
                       config.location ? "(" : "", config.location ? file : "",
                       config.location ? ":" : "", config.location ? line : "",
                       config.location ? ") " : "", color ? "\033[1;31m" : "",
                       msg, color ? "\033[0m" : "") < 0;
}

static int lines(int level, char *s)
{
        char *part;
        while ((part = strsep(&s, "\r\n")))
                if (*part && emit(level, part)) return 1;
        return 0;
}

static int from_stdin(int level, int enabled)
{
        enum { MAX_LINE = 1024 * 1024 };
        char chunk[8192];
        char *buf = malloc(MAX_LINE + 1);
        if (!buf) return 1;
        size_t used = 0;
        int rc = 0;
        ssize_t n;
        while ((n = read(STDIN_FILENO, chunk, sizeof chunk)) > 0) {
                for (ssize_t i = 0; i < n; i++) {
                        char c = chunk[i];
                        if (c == '\n' || c == '\r') {
                                buf[used] = 0;
                                if (used && enabled && emit(level, buf)) {
                                        rc = 1;
                                        goto done;
                                }
                                used = 0;
                        } else if (!c || used == MAX_LINE) {
                                builtin_error("expected text lines of at most 1 MiB");
                                rc = 1;
                                goto done;
                        } else {
                                buf[used++] = c;
                        }
                }
        }
        if (n < 0) rc = 1;
        else if (used && enabled) {
                buf[used] = 0;
                rc = emit(level, buf);
        }
done:
        free(buf);
        return rc;
}

static int message(WORD_LIST *args, int level, int probe)
{
        int enabled = level <= config.level && config.target != TARGET_NULL;
        if (!args && probe) return !enabled;
        int literal = args && !strcmp(args->word->word, "--");
        if (literal) args = args->next;
        if (!args) {
                builtin_usage();
                return 2;
        }
        if (!literal && !args->next && !strcmp(args->word->word, "-"))
                return from_stdin(level, enabled);
        if (!enabled) return 0;
        size_t size = 0;
        for (WORD_LIST *p = args; p; p = p->next) {
                size_t n = strlen(p->word->word) + 1;
                if (size + n < size) return 1;
                size += n;
        }
        char *buf = malloc(size);
        if (!buf) return 1;
        char *end = buf;
        for (; args; args = args->next) {
                end = stpcpy(end, args->word->word);
                if (args->next) *end++ = ' ';
        }
        int rc = lines(level, buf);
        free(buf);
        return rc;
}

#define EXPORT(name, fn, usage, help) \
        static char *name##_doc[] = { help, NULL }; \
        struct builtin __attribute__((visibility("default"))) name##_struct = { \
                #name, fn, BUILTIN_ENABLED, name##_doc, #name usage, NULL }

EXPORT(log_open, open_log, " [NAME [TARGET]]", "Configure logging using the arguments and BASH_LOG_* variables.");
EXPORT(log_close, close_log, "", "Reset logging to stderr at info level.");

#define LOGGER(name, level, probe, usage) \
        static int name##_fn(WORD_LIST *args) { return message(args, level, probe); } \
        EXPORT(name, name##_fn, usage, "Log words or read lines with -. Use -- for literal arguments.")

LOGGER(log_msg, LOG_INFO, 0, " [--] MESSAGE ...");
LOGGER(log_emerg, LOG_EMERG, 1, " [[--] MESSAGE ...]");
LOGGER(log_alert, LOG_ALERT, 1, " [[--] MESSAGE ...]");
LOGGER(log_crit, LOG_CRIT, 1, " [[--] MESSAGE ...]");
LOGGER(log_err, LOG_ERR, 1, " [[--] MESSAGE ...]");
LOGGER(log_warning, LOG_WARNING, 1, " [[--] MESSAGE ...]");
LOGGER(log_notice, LOG_NOTICE, 1, " [[--] MESSAGE ...]");
LOGGER(log_info, LOG_INFO, 1, " [[--] MESSAGE ...]");
LOGGER(log_debug, LOG_DEBUG, 1, " [[--] MESSAGE ...]");
