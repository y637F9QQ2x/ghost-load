# ghost-load BOF -- Thread pool deferred DLL execution with auto-unload.

NAME    := ghost_load
COMMON  := common

CC_X64  := x86_64-w64-mingw32-gcc
STRIP64 := objcopy --strip-unneeded

CFLAGS  := -I$(COMMON) -Os -fno-jump-tables -fno-asynchronous-unwind-tables -c -DBOF
WARN    := -Wall -Wextra

all: $(NAME).x64.o

$(NAME).x64.o: entry.c
	$(CC_X64) $(CFLAGS) $(WARN) -o $@ entry.c
	$(STRIP64) $@

# Standalone test exe -- links ntdll for Ldr*/Tp* stubs via import lib.
test: entry.c
	$(CC_X64) -I$(COMMON) -g -O0 -DTEST -o $(NAME).exe entry.c $(COMMON)/beacon_stubs.c -lntdll

# Verify no CRT helper relocations and no sensitive strings.
verify: $(NAME).x64.o
	@objdump -r $(NAME).x64.o | grep -E '__chkstk_ms|__udivdi3|__divdi3|__u?moddi3' \
	  && echo "WARNING: CRT helper relocation present" || echo "OK: no CRT helper relocations"
	@echo "--- .rdata string check ---"
	@objdump -s -j .rdata $(NAME).x64.o 2>/dev/null || echo "(no .rdata section)"
	@echo "--- DFR symbol check ---"
	@objdump -t $(NAME).x64.o | grep -iE 'NTDLL\$$|KERNEL32\$$|KERNELBASE\$$|ADVAPI32\$$' \
	  && echo "WARNING: DFR symbols found" || echo "OK: no NTDLL/KERNEL32 DFR symbols"
	@echo "--- sensitive string check ---"
	@strings $(NAME).x64.o | grep -iE 'ntdll|kernel32|kernelbase|advapi|NtAlloc|NtWrite|NtProtect|NtCreate|NtMap|NtOpen|NtFlush|NtSet|NtQuery|NtClose|LdrLoad|LdrGet|LdrUnload|TpAlloc|TpPost|TpWait|TpRelease|TpCallback|TpDisassoc' \
	  && echo "WARNING: sensitive strings found" || echo "OK: no sensitive strings"

clean:
	rm -f *.o *.exe

.PHONY: all test verify clean
