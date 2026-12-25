# SPDX-License-Identifier: GPL-2.0-or-later
# Standalone build for Windows x64 WFP TCP congestion control driver & tools.
# Always build inside cgroup v2 limits (see AGENTS.md / global rule).

CC        := x86_64-w64-mingw32-gcc
DLLTOOL   := x86_64-w64-mingw32-dlltool
HOST_CC   := gcc

BUILD     := build
EBPF_DIR  := ../../ebpf/tcp-cc

KCFLAGS   := -O2 -Wall -Wextra -Wno-unused-function -Wno-unused-parameter \
             -ffreestanding -fno-builtin -fno-stack-protector -mno-stack-arg-probe \
             -mno-red-zone -mno-avx -mno-avx2 -DPOOL_TAGGING=1 -DCBCC_CC2 \
             -I/usr/x86_64-w64-mingw32/include/ddk

MODEL_FLAGS := -Wno-type-limits -Wno-unknown-pragmas -Wno-sign-compare \
               -Ishim -I$(EBPF_DIR)

KLDFLAGS  := -nostdlib -Wl,--subsystem,native \
             -Wl,--entry,DriverEntry -Wl,--dynamicbase -Wl,--nxcompat \
             -s -Wl,--no-insert-timestamp

UCFLAGS   := -O2 -Wall -Wextra -Wno-unused-parameter -I$(EBPF_DIR)

.PHONY: all clean test

all: $(BUILD)/tcp-cc-win.sys $(BUILD)/cbcc_ctl.exe $(BUILD)/cbcc_bench.exe $(BUILD)/model_win_test.exe

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/libfwpkclnt.a: fwpkclnt.def | $(BUILD)
	$(DLLTOOL) -d $< -l $@ -m i386:x86-64

$(BUILD)/cbcc_model_k.o: cbcc_model.c cbcc_model.h shim/vmlinux.h shim/bpf/bpf_helpers.h shim/bpf/bpf_tracing.h $(EBPF_DIR)/cc.bpf.c $(EBPF_DIR)/cbcc.h $(EBPF_DIR)/tuning.bpf.h | $(BUILD)
	$(CC) $(KCFLAGS) $(MODEL_FLAGS) -c -o $@ cbcc_model.c

$(BUILD)/calibox_cc.o: calibox_cc.c wfp_shim.h cbcc_pkt.h cbcc_model.h include/cbcc_win_ioctl.h | $(BUILD)
	$(CC) $(KCFLAGS) -I$(EBPF_DIR) -c -o $@ calibox_cc.c

$(BUILD)/tcp-cc-win.sys: $(BUILD)/calibox_cc.o $(BUILD)/cbcc_model_k.o $(BUILD)/libfwpkclnt.a
	$(CC) $(KLDFLAGS) -o $@ $(BUILD)/calibox_cc.o $(BUILD)/cbcc_model_k.o $(BUILD)/libfwpkclnt.a -lndis -lntoskrnl -lhal

$(BUILD)/cbcc_ctl.exe: cbcc_ctl.c include/cbcc_win_ioctl.h $(EBPF_DIR)/cbcc.h | $(BUILD)
	$(CC) $(UCFLAGS) -o $@ cbcc_ctl.c -lws2_32

$(BUILD)/cbcc_bench.exe: cbcc_bench.c include/cbcc_win_ioctl.h $(EBPF_DIR)/cbcc.h | $(BUILD)
	$(CC) $(UCFLAGS) -o $@ cbcc_bench.c -lws2_32

$(BUILD)/model_win_test.exe: model_win_test.c cbcc_model.c cbcc_model.h shim/vmlinux.h shim/bpf/bpf_helpers.h shim/bpf/bpf_tracing.h $(EBPF_DIR)/cc.bpf.c $(EBPF_DIR)/cbcc.h $(EBPF_DIR)/tuning.bpf.h | $(BUILD)
	$(CC) -O2 -Wall -Wextra -Wno-unused-function -Wno-unused-parameter $(MODEL_FLAGS) -DCBCC_CC2 -o $@ model_win_test.c cbcc_model.c

$(BUILD)/model_win_test: model_win_test.c cbcc_model.c cbcc_model.h shim/vmlinux.h shim/bpf/bpf_helpers.h shim/bpf/bpf_tracing.h $(EBPF_DIR)/cc.bpf.c $(EBPF_DIR)/cbcc.h $(EBPF_DIR)/tuning.bpf.h | $(BUILD)
	$(HOST_CC) -O2 -Wall -Wextra -Wno-unused-function -Wno-unused-parameter $(MODEL_FLAGS) -DCBCC_CC2 -o $@ model_win_test.c cbcc_model.c

test: $(BUILD)/model_win_test $(BUILD)/model_win_test.exe
	./$(BUILD)/model_win_test

clean:
	rm -rf $(BUILD)
