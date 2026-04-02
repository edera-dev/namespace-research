CC ?= gcc
CFLAGS = -Wall -Wextra -O2
LDFLAGS_STATIC = -static
LDFLAGS_PTHREAD = -lpthread

TOOLS = userns-probe deep-probe nft-stress

all: $(TOOLS)

userns-probe: userns-probe.c
	$(CC) $(CFLAGS) $(LDFLAGS_STATIC) -o $@ $< $(LDFLAGS_PTHREAD)

deep-probe: deep-probe.c
	$(CC) $(CFLAGS) $(LDFLAGS_STATIC) -o $@ $<

nft-stress: nft-stress.c
	$(CC) $(CFLAGS) $(LDFLAGS_STATIC) -o $@ $< $(LDFLAGS_PTHREAD)

clean:
	rm -f $(TOOLS)

.PHONY: all clean
