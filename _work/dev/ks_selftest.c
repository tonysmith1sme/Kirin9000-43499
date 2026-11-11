#define _GNU_SOURCE
#define __ARM 1
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "kernelsnitch/kernelsnitch.h"

int main(int argc, char **argv) {
  size_t collisions = argc > 1 ? (size_t)strtoul(argv[1], 0, 0) : 4;
  size_t threads = argc > 2 ? (size_t)strtoul(argv[2], 0, 0) : 8;
  printf("[selftest] same-process find+bruteforce mm_struct_sz=0x3c0 order=3 "
         "threads=%zu collisions=%zu\n", threads, collisions);
  size_t mm = kernelsnitch_param(0x3c0, 3, threads, collisions, 1, 0);
  printf("[selftest] result mm_struct=%zx\n", mm);
  return mm == (size_t)-1 ? 2 : 0;
}
