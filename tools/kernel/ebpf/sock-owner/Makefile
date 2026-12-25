CLANG ?= clang
OUT ?= build
# Without the directory, the object is the same wherever it is built.
CFLAGS := -O2 -g -target bpf -mcpu=v3 -Wall -Werror -Wno-missing-declarations -fdebug-compilation-dir=.
EMBED := ../../../../crates/sock-owner/bpf

.PHONY: all embed clean
all: $(OUT)/owner.bpf.o

$(OUT)/owner.bpf.o: owner.bpf.c Makefile
	@mkdir -p $(OUT)
	$(CLANG) $(CFLAGS) -c $< -o $@

# Update the object built into calibox-core.
embed: all
	mkdir -p $(EMBED)
	llvm-strip -g -o $(OUT)/owner.stripped $(OUT)/owner.bpf.o
	gzip -9nc $(OUT)/owner.stripped > $(EMBED)/owner.bpf.o.gz

clean:
	rm -rf $(OUT)
