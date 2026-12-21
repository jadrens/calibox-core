CLANG ?= clang
BPFTOOL ?= bpftool
CAPACITY ?= 128
BRUTAL_NAME ?= cb_brutal
PAGE_SIZE ?= $(shell getconf PAGESIZE)
OUT ?= build
BTF ?= /sys/kernel/btf/vmlinux
CFLAGS := -O2 -g -target bpf -mcpu=v3 -Wall -Werror -Wno-missing-declarations -I$(OUT) -I. \
	-DPEAK_CAPACITY=$(CAPACITY) -DBRUTAL_NAME='"$(BRUTAL_NAME)"' -DHOST_PAGE_SIZE=$(PAGE_SIZE)

# cc.bpf.o for kernels with tcp_congestion_ops.cwnd_event_tx_start (7.x),
# cc-legacy.bpf.o for 6.10+ kernels that report TX_START through cwnd_event.
.PHONY: all clean
all: $(OUT)/cc.bpf.o $(OUT)/cc-legacy.bpf.o $(OUT)/hook.bpf.o

$(OUT)/vmlinux.h:
	@mkdir -p $(OUT)
	$(BPFTOOL) btf dump file $(BTF) format c > $@

$(OUT)/cc.bpf.o: cc.bpf.c cbcc.h tuning.bpf.h $(OUT)/vmlinux.h
	$(CLANG) $(CFLAGS) -DCBCC_TX_START_OP -c $< -o $@

$(OUT)/cc-legacy.bpf.o: cc.bpf.c cbcc.h tuning.bpf.h $(OUT)/vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

$(OUT)/hook.bpf.o: hook.bpf.c cbcc.h tuning.bpf.h $(OUT)/vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

clean:
	rm -rf $(OUT)

.PHONY: test
test: all
	$(CLANG) -O2 -Wall -Werror -Wno-unknown-attributes -Wno-missing-declarations \
		-I$(OUT) -I. model_test.c -o $(OUT)/model_test
	$(OUT)/model_test
