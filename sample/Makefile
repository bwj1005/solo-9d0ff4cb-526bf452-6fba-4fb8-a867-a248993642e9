# gcc explicitly: "cc" may be shadowed by unrelated wrappers on PATH
CC      = gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
BINS    := report_writer fd_helper exporter_sigpipe exporter_exit141

.PHONY: all clean run test docker

all: $(BINS)

report_writer: report_writer.c
	$(CC) $(CFLAGS) -o $@ $<

fd_helper: fd_helper.c
	$(CC) $(CFLAGS) -o $@ $<

# The two versions of the spectrometer export program are built from one
# source, differing only in the broken-pipe termination behaviour.
exporter_sigpipe: break_exporter.c
	$(CC) $(CFLAGS) -DEXP_VARIANT=0 -o $@ $<

exporter_exit141: break_exporter.c
	$(CC) $(CFLAGS) -DEXP_VARIANT=1 -o $@ $<

clean:
	rm -f $(BINS)

run: all
	PORT=$${PORT:-8080} python3 ../web/app.py

test: all
	python3 ../tests/test_api.py
	python3 ../tests/test_break_pipe.py

docker:
	docker compose up --build
