CC     = gcc
CFLAGS = -std=gnu11 -Wall -Wextra -O2

all: vmtrace short-loop

vmtrace: vmtrace.c
	$(CC) $(CFLAGS) -o vmtrace vmtrace.c

short-loop: short-loop.asm
	nasm -f elf64 short-loop.asm -o short-loop.o
	ld short-loop.o -o short-loop

clean:
	rm -f vmtrace short-loop short-loop.o

.PHONY: all clean