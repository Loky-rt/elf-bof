# Linux BOF SDK
#
# Usage:
#   make                           Build all architectures (full SDK, with Ax* wrappers)
#   make x64                       Build for Linux x86_64 (full SDK)
#   make arm64                     Build for Linux ARM64   (full SDK)
#   make standalone                Build standalone libraries for all architectures
#   make standalone-x64            Build standalone x64 (no Ax* wrappers)
#   make standalone-arm64          Build standalone ARM64 (no Ax* wrappers)
#   make BOF_DEPS_ALLOW_DLOPEN=0   build Strict mode
#   make BOF_DEPS_ALLOW_DLOPEN=1   build Flexible mode
#   make clean                     Remove build artifacts
#
# Standalone mode (-DNAX_BOF_STANDALONE):
#   Strips all Ax* declarations, implementations and symbol table entries.
#   The Beacon* API and libc mappings (memset, memcpy, etc.) remain available.
#
# Dependencies:
#   sudo apt install gcc-i686-linux-gnu gcc-aarch64-linux-gnu gcc-arm-linux-gnueabihf

BOF_DEPS_ALLOW_DLOPEN ?= 1

CFLAGS          = -O2 -Wall -Wextra -Wno-unused-parameter -fPIC -Iinclude -DBOF_DEPS_ALLOW_DLOPEN=$(BOF_DEPS_ALLOW_DLOPEN)
CFLAGS_STANDALONE = $(CFLAGS) -DNAX_BOF_STANDALONE
SRCS            = src/elf_bof.c src/bof_async.c src/bof_api.c src/nax_bof_sdk.c src/bof_deps.c

.PHONY: all x64 arm64 standalone standalone-x64 standalone-arm64 clean clean-o

all: clean x64 arm64 clean-o

x64:
	@mkdir -p build/x64 lib
	@for f in $(SRCS); do \
		gcc $(CFLAGS) -c -o build/x64/$$(basename $$f .c).o $$f || exit 1; \
	done
	@ar rcs lib/libelf_bof_x64.a build/x64/*.o
	@echo "[+] lib/libelf_bof_x64.a"

arm64:
	@if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then \
		echo "[!] arm64: compiler not found. Install: sudo apt install gcc-aarch64-linux-gnu"; \
		exit 1; \
	fi
	@mkdir -p build/arm64 lib
	@for f in $(SRCS); do \
		aarch64-linux-gnu-gcc $(CFLAGS) -c -o build/arm64/$$(basename $$f .c).o $$f || exit 1; \
	done
	@aarch64-linux-gnu-ar rcs lib/libelf_bof_arm64.a build/arm64/*.o
	@echo "[+] lib/libelf_bof_arm64.a"

standalone: clean standalone-x64 standalone-arm64 clean-o

standalone-x64:
	@mkdir -p build/standalone-x64 lib
	@for f in $(SRCS); do \
		gcc $(CFLAGS_STANDALONE) -c -o build/standalone-x64/$$(basename $$f .c).o $$f || exit 1; \
	done
	@ar rcs lib/libelf_bof_x64.a build/standalone-x64/*.o
	@echo "[+] lib/libelf_bof_x64.a (standalone)"

standalone-arm64:
	@if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then \
		echo "[!] arm64: compiler not found. Install: sudo apt install gcc-aarch64-linux-gnu"; \
		exit 1; \
	fi
	@mkdir -p build/standalone-arm64 lib
	@for f in $(SRCS); do \
		aarch64-linux-gnu-gcc $(CFLAGS_STANDALONE) -c -o build/standalone-arm64/$$(basename $$f .c).o $$f || exit 1; \
	done
	@aarch64-linux-gnu-ar rcs lib/libelf_bof_arm64.a build/standalone-arm64/*.o
	@echo "[+] lib/libelf_bof_arm64.a (standalone)"

clean:
	@(rm -rf build lib) && echo '[+] cleaning'
clean-o:
	@(find . -type f -name '*.o' |xargs rm) && echo '[+] Temporary files deleted'
