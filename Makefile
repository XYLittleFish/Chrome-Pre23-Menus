# Linux -> Windows x64 cross-compilation Makefile for Chrome Pre23 Menus.
#
# Supported toolchains:
#   1. MinGW-w64 (default):  make            (or make mingw)
#   2. Clang + xwin (MSVC):  make clang-xwin XWIN_DIR=~/.cache/xwin
#
# Outputs:
#   build/wtsapi32.dll
#   build/self_verify.exe
#   build/chrome_pre23_menus.ini

BUILD_DIR := build
OBJ_DIR   := $(BUILD_DIR)/obj

DLL_OUT    := $(BUILD_DIR)/wtsapi32.dll
VERIFY_OUT := $(BUILD_DIR)/self_verify.exe
DUMP_OUT   := $(BUILD_DIR)/locator_dump
INI_OUT    := $(BUILD_DIR)/chrome_pre23_menus.ini

# Prefer win32-thread MinGW variant to avoid libwinpthread completely.
MINGW_CXX := $(shell command -v x86_64-w64-mingw32-g++-win32 || command -v x86_64-w64-mingw32-g++)
MINGW_CC  := $(shell command -v x86_64-w64-mingw32-gcc-win32 || command -v x86_64-w64-mingw32-gcc)

MINGW_DEFS := -DUNICODE -D_UNICODE -DNOMINMAX -D_WIN32_WINNT=0x0601 -D__USE_MINGW_ANSI_STDIO=1
MINGW_CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -fno-exceptions -fno-rtti \
                  -ffunction-sections -fdata-sections $(MINGW_DEFS)
MINGW_LDFLAGS  := -static -static-libgcc -static-libstdc++ -Wl,--gc-sections -s

XWIN_DIR ?= $(HOME)/.cache/xwin

.PHONY: all mingw clang-xwin dump clean check-mingw check-clang-xwin

all: mingw

check-mingw:
	@if [ -z "$(MINGW_CXX)" ] || [ -z "$(MINGW_CC)" ]; then \
		echo "Error: MinGW-w64 x86_64 cross-compiler not found."; \
		echo "Install on Debian/Ubuntu: sudo apt install g++-mingw-w64-x86-64-win32"; \
		exit 1; \
	fi

$(OBJ_DIR):
	@mkdir -p $(OBJ_DIR)

mingw: check-mingw $(OBJ_DIR)
	@echo "[1/3] Toolchain: $(MINGW_CXX)"
	@echo "[2/3] Building $(DLL_OUT) (MinGW-w64 x64) ..."
	$(MINGW_CC) -c src/wtsapi32_thunks.S -o $(OBJ_DIR)/wtsapi32_thunks.o
	$(MINGW_CXX) $(MINGW_CXXFLAGS) -c src/wtsapi32_proxy.cpp -o $(OBJ_DIR)/wtsapi32_proxy.o
	$(MINGW_CXX) $(MINGW_CXXFLAGS) -c src/pre23_menus_patch.cpp -o $(OBJ_DIR)/pre23_menus_patch.o
	$(MINGW_CXX) -shared $(MINGW_LDFLAGS) \
		$(OBJ_DIR)/wtsapi32_thunks.o \
		$(OBJ_DIR)/wtsapi32_proxy.o \
		$(OBJ_DIR)/pre23_menus_patch.o \
		wtsapi32.def -lkernel32 -o $(DLL_OUT)
	@echo "[3/3] Building $(VERIFY_OUT) ..."
	$(MINGW_CXX) $(MINGW_CXXFLAGS) $(MINGW_LDFLAGS) -municode \
		tests/self_verify.cpp -ladvapi32 -o $(VERIFY_OUT)
	@cp -f chrome_pre23_menus.ini $(INI_OUT)
	@ls -lh $(DLL_OUT) $(VERIFY_OUT)

check-clang-xwin:
	@for t in clang-cl llvm-ml lld-link; do \
		command -v $$t >/dev/null 2>&1 || { echo "Error: $$t not found (install clang lld llvm)"; exit 1; }; \
	done
	@test -d "$(XWIN_DIR)/crt/include" || { \
		echo "Error: XWIN_DIR=$(XWIN_DIR) does not contain MSVC CRT/SDK headers."; \
		echo "Fetch with: xwin --accept-license splat --output $(XWIN_DIR)"; \
		exit 1; \
	}

XWIN_INC := /imsvc "$(XWIN_DIR)/crt/include" \
            /imsvc "$(XWIN_DIR)/sdk/include/ucrt" \
            /imsvc "$(XWIN_DIR)/sdk/include/um" \
            /imsvc "$(XWIN_DIR)/sdk/include/shared"
XWIN_LIB := /LIBPATH:"$(XWIN_DIR)/crt/lib/x86_64" \
            /LIBPATH:"$(XWIN_DIR)/sdk/lib/ucrt/x86_64" \
            /LIBPATH:"$(XWIN_DIR)/sdk/lib/um/x86_64"
CLANGCL_FLAGS := -m64 /nologo /c /std:c++20 /utf-8 /O2 /W4 /MT /EHsc /GR- \
                 /DUNICODE /D_UNICODE /DNOMINMAX /D_WIN32_WINNT=0x0601 /D_CRT_SECURE_NO_WARNINGS $(XWIN_INC)

clang-xwin: check-clang-xwin $(OBJ_DIR)
	@echo "[1/3] Toolchain: clang-cl + llvm-ml + lld-link (XWIN_DIR=$(XWIN_DIR))"
	@echo "[2/3] Building $(DLL_OUT) (MSVC /MT parity) ..."
	llvm-ml -m64 /c /Fo"$(OBJ_DIR)/wtsapi32_thunks.obj" src/wtsapi32_thunks.asm
	clang-cl $(CLANGCL_FLAGS) /Fo"$(OBJ_DIR)/wtsapi32_proxy.obj" src/wtsapi32_proxy.cpp
	clang-cl $(CLANGCL_FLAGS) /Fo"$(OBJ_DIR)/pre23_menus_patch.obj" src/pre23_menus_patch.cpp
	lld-link /nologo /machine:x64 /DLL /OPT:REF /OPT:ICF /DEF:wtsapi32.def $(XWIN_LIB) \
		/OUT:"$(DLL_OUT)" /IMPLIB:"$(OBJ_DIR)/wtsapi32.lib" \
		$(OBJ_DIR)/wtsapi32_thunks.obj $(OBJ_DIR)/wtsapi32_proxy.obj $(OBJ_DIR)/pre23_menus_patch.obj \
		kernel32.lib
	@echo "[3/3] Building $(VERIFY_OUT) ..."
	clang-cl $(CLANGCL_FLAGS) /Fo"$(OBJ_DIR)/self_verify.obj" tests/self_verify.cpp
	lld-link /nologo /machine:x64 /OPT:REF /OPT:ICF $(XWIN_LIB) \
		/OUT:"$(VERIFY_OUT)" $(OBJ_DIR)/self_verify.obj kernel32.lib advapi32.lib
	@cp -f chrome_pre23_menus.ini $(INI_OUT)
	@ls -lh $(DLL_OUT) $(VERIFY_OUT)

dump: $(BUILD_DIR)
	g++ -std=c++20 -O2 -Wall -Wextra tools/locator_dump.cpp -o $(DUMP_OUT)
	@ls -lh $(DUMP_OUT)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)
