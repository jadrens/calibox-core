CC      := x86_64-w64-mingw32-gcc
DLLTOOL := x86_64-w64-mingw32-dlltool
BUILD   := build

KCFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-parameter \
           -DCBFTCP_KERNEL -D_WIN32_WINNT=0x0602 -DNTDDI_VERSION=0x06020000 \
           -ffreestanding -fno-stack-protector -mno-red-zone -mno-stack-arg-probe \
           -fno-tree-loop-distribute-patterns \
           -Iinclude -I/usr/x86_64-w64-mingw32/include/ddk

KLDFLAGS := -nostdlib -Wl,--subsystem,native \
            -s -Wl,--no-insert-timestamp \
            -Wl,--entry,DriverEntry -Wl,--dynamicbase -Wl,--nxcompat \
            -Wl,--file-alignment,0x200 -Wl,--section-alignment,0x1000

UCFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0601 -Iinclude
ULDFLAGS := -lws2_32

.PHONY: all clean

all: $(BUILD)/ftcp-win.sys $(BUILD)/ftcp_ctl.exe $(BUILD)/ftcp_test.exe

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/libfwpkclnt.a: fwpkclnt.def | $(BUILD)
	$(DLLTOOL) -d $< -l $@ -m i386:x86-64

$(BUILD)/calibox_ftcp.o: calibox_ftcp.c wfp_shim.h include/cbftcp_ioctl.h | $(BUILD)
	$(CC) $(KCFLAGS) -c $< -o $@

$(BUILD)/ftcp-win.sys: $(BUILD)/calibox_ftcp.o $(BUILD)/libfwpkclnt.a
	$(CC) $(KLDFLAGS) $< -o $@ -L$(BUILD) -lfwpkclnt -lndis -lntoskrnl

$(BUILD)/ftcp_ctl.exe: ftcp_ctl.c include/cbftcp_ioctl.h | $(BUILD)
	$(CC) $(UCFLAGS) $< -o $@

$(BUILD)/ftcp_test.exe: ftcp_test.c include/cbftcp_ioctl.h | $(BUILD)
	$(CC) $(UCFLAGS) $< -o $@ $(ULDFLAGS)

clean:
	rm -rf $(BUILD)
