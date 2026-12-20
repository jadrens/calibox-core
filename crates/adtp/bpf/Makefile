CLANG ?= clang
ARCH  ?= x86

BPF_TARGET_ARCH := __TARGET_ARCH_$(ARCH)
BPF_CFLAGS := -O2 -g -Wall -Wextra -target bpf -D$(BPF_TARGET_ARCH)

SYS_INC := $(shell if [ -d /usr/include/x86_64-linux-gnu ] && [ "$(ARCH)" = "x86" ]; then echo -I/usr/include/x86_64-linux-gnu; elif [ -d /usr/include/aarch64-linux-gnu ] && [ "$(ARCH)" = "arm64" ]; then echo -I/usr/include/aarch64-linux-gnu; fi)

TARGETS := adtp_faketcp.o adtp_mimic.o

.PHONY: all clean

all: $(TARGETS)

%.o: %.c
	$(CLANG) $(BPF_CFLAGS) $(SYS_INC) -c $< -o $@

clean:
	rm -f $(TARGETS)
