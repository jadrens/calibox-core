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
# cc-legacy.bpf.o for 6.10+ kernels that report TX_START through cwnd_event,
# cc-v60.bpf.o for 6.0-6.9, cc-v515.bpf.o for 5.15-5.19. load.sh picks one.
.PHONY: all clean
CC_OBJS := $(addprefix $(OUT)/,cc.bpf.o cc-legacy.bpf.o cc-v60.bpf.o cc-v515.bpf.o)
all: $(CC_OBJS) $(OUT)/hook.bpf.o

$(OUT)/vmlinux.h:
	@mkdir -p $(OUT)
	$(BPFTOOL) btf dump file $(BTF) format c > $@

$(OUT)/cc.bpf.o: VARIANT := -DCBCC_TX_START_OP
$(OUT)/cc-v60.bpf.o: VARIANT := -DCBCC_CC2
$(OUT)/cc-v515.bpf.o: VARIANT := -DCBCC_NO_CC
$(CC_OBJS): cc.bpf.c cbcc.h tuning.bpf.h $(OUT)/vmlinux.h
	$(CLANG) $(CFLAGS) $(VARIANT) -c $< -o $@

$(OUT)/hook.bpf.o: hook.bpf.c cbcc.h tuning.bpf.h $(OUT)/vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

clean:
	rm -rf $(OUT)

.PHONY: test
test: all $(OUT)/model_test $(OUT)/model_test-v515
	$(OUT)/model_test
	$(OUT)/model_test-v515

$(OUT)/model_test-v515: VARIANT := -DCBCC_NO_CC
$(OUT)/model_test $(OUT)/model_test-v515: model_test.c sim.h cc.bpf.c cbcc.h tuning.bpf.h $(OUT)/vmlinux.h
	$(CLANG) -O2 -Wall -Werror -Wno-unknown-attributes -Wno-missing-declarations \
		-I$(OUT) -I. $(VARIANT) model_test.c -o $@
