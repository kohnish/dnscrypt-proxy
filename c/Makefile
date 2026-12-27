CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra

doh-resolver: resolver.c
	$(CC) $(CFLAGS) -o $@ resolver.c -lcurl

clean:
	rm -f doh-resolver

.PHONY: clean
