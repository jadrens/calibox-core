CLANG ?= clang
ARCH  ?= x86

BPF_TARGET_ARCH := __TARGET_ARCH_$(ARCH)
# Without the directory, the object is the same wherever it is built.
BPF_CFLAGS := -O2 -g -Wall -Wextra -target bpf -D$(BPF_TARGET_ARCH) -fdebug-compilation-dir=.

SYS_INC := $(shell if [ -d /usr/include/x86_64-linux-gnu ] && [ "$(ARCH)" = "x86" ]; then echo -I/usr/include/x86_64-linux-gnu; elif [ -d /usr/include/aarch64-linux-gnu ] && [ "$(ARCH)" = "arm64" ]; then echo -I/usr/include/aarch64-linux-gnu; fi)

TARGETS := syn_bait.o
EMBED := ../../../../crates/direct-lab/bpf

.PHONY: all embed clean

all: $(TARGETS)

%.o: %.c
	$(CLANG) $(BPF_CFLAGS) $(SYS_INC) -c $< -o $@

# Update the object built into calibox-core.
embed: all
	cp $(TARGETS) $(EMBED)/

clean:
	rm -f $(TARGETS)
