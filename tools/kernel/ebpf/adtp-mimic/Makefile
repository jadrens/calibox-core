CLANG ?= clang
ARCH  ?= x86

BPF_TARGET_ARCH := __TARGET_ARCH_$(ARCH)
BPF_CFLAGS := -O2 -g -Wall -Wextra -target bpf -D$(BPF_TARGET_ARCH)

SYS_INC := $(shell if [ -d /usr/include/x86_64-linux-gnu ] && [ "$(ARCH)" = "x86" ]; then echo -I/usr/include/x86_64-linux-gnu; elif [ -d /usr/include/aarch64-linux-gnu ] && [ "$(ARCH)" = "arm64" ]; then echo -I/usr/include/aarch64-linux-gnu; fi)

TARGETS := adtp_mimic.o
EMBED := ../../../../crates/adtp/bpf

.PHONY: all embed clean

all: $(TARGETS)

%.o: %.c
	$(CLANG) $(BPF_CFLAGS) $(SYS_INC) -c $< -o $@

# Update the object built into calibox-core. It is built with clang 18, use CLANG=clang-18.
embed: all
	llvm-strip -g -R .BTF -R .BTF.ext -o $(EMBED)/adtp_mimic.o adtp_mimic.o

clean:
	rm -f $(TARGETS)
