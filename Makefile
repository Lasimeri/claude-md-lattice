CC      ?= tcc
CFLAGS  ?= -Wall -Werror
LDFLAGS ?=
PREFIX  ?= $(HOME)/bin
CONFDIR ?= $(HOME)/.config/claude-md-lattice

.PHONY: all test audit-pii install clean

all: claude-md-lattice claude-md-timestamp

claude-md-lattice: src/claude-md-lattice.c
	$(CC) $(CFLAGS) -o $@ $<

claude-md-timestamp: src/claude-md-timestamp.c
	$(CC) $(CFLAGS) -o $@ $<

test_lattice: tests/test_lattice.c src/claude-md-lattice.c
	$(CC) $(CFLAGS) -lm -o $@ tests/test_lattice.c

audit_public_repo: tests/audit_public_repo.c
	$(CC) $(CFLAGS) -o $@ $<

test: all test_lattice audit_public_repo
	./test_lattice examples/sample.lat
	./audit_public_repo .

audit-pii: audit_public_repo
	./audit_public_repo .

install: all
	install -d -m 0755 "$(PREFIX)"
	install -d -m 0700 "$(CONFDIR)"
	install -m 0755 claude-md-lattice "$(PREFIX)/claude-md-lattice"
	install -m 0755 claude-md-timestamp "$(PREFIX)/claude-md-timestamp"
	"$(PREFIX)/claude-md-lattice" --init-key --dry-run --spec examples/sample.lat >/dev/null || true

clean:
	rm -f claude-md-lattice claude-md-timestamp test_lattice audit_public_repo
