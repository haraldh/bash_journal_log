PREFIX ?= /usr/local
SHELL_HEADERS ?= /usr/include/bash
CFLAGS ?= -O2 -g
headers = -I$(SHELL_HEADERS) -I$(SHELL_HEADERS)/include -I$(SHELL_HEADERS)/builtins

.PHONY: all clean install check stress
all: log.so

log-test.so: CPPFLAGS += -DJOURNAL_PATH='"journal.sock"'
log.so log-test.so: log.c
	$(CC) $(CPPFLAGS) $(headers) $(CFLAGS) -std=gnu11 -Wall -Wextra -fPIC -fvisibility=hidden -shared $(LDFLAGS) -o $@ $< $(LDLIBS)


check: log.so log-test.so
	MODULE="$(CURDIR)/log-test.so" bash --noprofile --norc test.sh

stress: log-test.so
	MODULE="$(CURDIR)/log-test.so" python3 stress.py

install: log.so
	install -Dm755 log.so "$(DESTDIR)$(PREFIX)/lib/log.so"

clean:
	rm -f log.so log-test.so log.o
