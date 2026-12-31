CC ?= cc
CFLAGS ?= -std=c17 -O2 -Wall -Wextra -Wpedantic -Werror
LDLIBS ?= -lcrypto
.PHONY: all test clean
all: fim
fim: src/main.c
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)
test: fim
	python3 tests/test_fim.py
clean:
	rm -f fim
