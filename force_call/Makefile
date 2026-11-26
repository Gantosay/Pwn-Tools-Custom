# Builds both a PIE and a non-PIE copy of the same test target, exactly
# like a real CTF challenge set might ship either hardening level.

CC      = gcc
CFLAGS  = -fno-stack-protector -w

all: sample_nopie sample_pie sample_stripped

sample_nopie: sample.c
	$(CC) -no-pie $(CFLAGS) -o $@ $<

sample_pie: sample.c
	$(CC) -pie $(CFLAGS) -o $@ $<

sample_stripped: sample_nopie
	cp sample_nopie sample_stripped
	strip sample_stripped

clean:
	rm -f sample_nopie sample_pie sample_stripped

.PHONY: all clean
