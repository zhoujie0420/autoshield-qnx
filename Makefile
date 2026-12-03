CC ?= cc
QCC ?= qcc
CFLAGS = -std=c11 -O2 -Wall -Wextra

.PHONY: host qnx test clean

host: c-src/autoshield_resmgr.c
	$(CC) $(CFLAGS) c-src/autoshield_resmgr.c -o autoshield_resmgr

qnx: c-src/autoshield_resmgr.c
	$(QCC) -Vgcc_ntox86_64 $(CFLAGS) c-src/autoshield_resmgr.c -o autoshield_resmgr_qnx

test: host
	./autoshield_resmgr --self-test

clean:
	rm -f autoshield_resmgr autoshield_resmgr_qnx
