CC       ?= clang
LD       ?= lld-link
TARGET   ?= aarch64-pc-windows-msvc

CFLAGS   := --target=$(TARGET) -ffreestanding -fno-stack-protector -fno-builtin \
            -mno-red-zone -fno-strict-aliasing -mgeneral-regs-only \
            -fshort-wchar -Os -Wall -Wextra -Werror
ASFLAGS  := --target=$(TARGET) -c
LDFLAGS  := /subsystem:efi_application /entry:efi_main /machine:arm64 \
            /nodefaultlib /filealign:512 /base:0x0 /opt:ref /opt:icf

OBJS     := OpdChainloader.obj trampoline.obj

.PHONY: all clean

all: OpdChainloader.efi

OpdChainloader.obj: OpdChainloader.c efi_minimal.h fdt_template.h
	$(CC) $(CFLAGS) -c $< -o $@

trampoline.obj: trampoline.S
	$(CC) $(ASFLAGS) $< -o $@

OpdChainloader.efi: $(OBJS)
	$(LD) $(LDFLAGS) /out:$@ $(OBJS)

clean:
	rm -f $(OBJS) OpdChainloader.efi
