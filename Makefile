# Makefile for building libuECC.a and running the standalone C tests.
#
# Examples:
#   make
#   make test
#   make UECC_OPTIMIZATION_LEVEL=3 UECC_CONSTANT_TIME=1 test
#   make CC=arm-none-eabi-gcc AR=arm-none-eabi-ar \
#        CFLAGS="-mcpu=cortex-m4 -mthumb -Os" UECC_OPTIMIZATION_LEVEL=3

CC        ?= cc
AR        ?= ar
ifeq ($(origin ARFLAGS), default)
  ARFLAGS := rcs
endif
CFLAGS    ?= -O2 -Wall -Wextra
BUILD_DIR ?= build

UECC_DEFINES :=
ifdef UECC_OPTIMIZATION_LEVEL
  UECC_DEFINES += -DuECC_OPTIMIZATION_LEVEL=$(UECC_OPTIMIZATION_LEVEL)
endif
ifdef UECC_CONSTANT_TIME
  UECC_DEFINES += -DuECC_CONSTANT_TIME=$(UECC_CONSTANT_TIME)
endif
ifdef UECC_VLI_NATIVE_LITTLE_ENDIAN
  UECC_DEFINES += -DuECC_VLI_NATIVE_LITTLE_ENDIAN=$(UECC_VLI_NATIVE_LITTLE_ENDIAN)
endif
ifdef UECC_SUPPORT_COMPRESSED_POINT
  UECC_DEFINES += -DuECC_SUPPORT_COMPRESSED_POINT=$(UECC_SUPPORT_COMPRESSED_POINT)
endif
ifdef UECC_RFC6979_CONFORMANT
  UECC_DEFINES += -DuECC_RFC6979_CONFORMANT=$(UECC_RFC6979_CONFORMANT)
endif
ifdef UECC_ENABLE_VLI_API
  UECC_DEFINES += -DuECC_ENABLE_VLI_API=$(UECC_ENABLE_VLI_API)
endif
ifdef UECC_SECP256K1_GLV
  UECC_DEFINES += -DuECC_SECP256K1_GLV=$(UECC_SECP256K1_GLV)
endif
ifdef UECC_SUPPORTS_SECP160R1
  UECC_DEFINES += -DuECC_SUPPORTS_secp160r1=$(UECC_SUPPORTS_SECP160R1)
endif
ifdef UECC_SUPPORTS_SECP192R1
  UECC_DEFINES += -DuECC_SUPPORTS_secp192r1=$(UECC_SUPPORTS_SECP192R1)
endif
ifdef UECC_SUPPORTS_SECP224R1
  UECC_DEFINES += -DuECC_SUPPORTS_secp224r1=$(UECC_SUPPORTS_SECP224R1)
endif
ifdef UECC_SUPPORTS_SECP256R1
  UECC_DEFINES += -DuECC_SUPPORTS_secp256r1=$(UECC_SUPPORTS_SECP256R1)
endif
ifdef UECC_SUPPORTS_SECP256K1
  UECC_DEFINES += -DuECC_SUPPORTS_secp256k1=$(UECC_SUPPORTS_SECP256K1)
endif
ifdef UECC_SUPPORTS_SECP384R1
  UECC_DEFINES += -DuECC_SUPPORTS_secp384r1=$(UECC_SUPPORTS_SECP384R1)
endif
ifdef UECC_SUPPORTS_BRAINPOOLP256R1
  UECC_DEFINES += -DuECC_SUPPORTS_brainpoolP256r1=$(UECC_SUPPORTS_BRAINPOOLP256R1)
endif
ifdef UECC_SUPPORTS_BRAINPOOLP384R1
  UECC_DEFINES += -DuECC_SUPPORTS_brainpoolP384r1=$(UECC_SUPPORTS_BRAINPOOLP384R1)
endif
ifdef UECC_PLATFORM
  UECC_DEFINES += -DuECC_PLATFORM=$(UECC_PLATFORM)
endif
ifdef UECC_WORD_SIZE
  UECC_DEFINES += -DuECC_WORD_SIZE=$(UECC_WORD_SIZE)
endif

ALL_CFLAGS := -std=gnu99 -I. $(CFLAGS) $(UECC_DEFINES) $(CPPFLAGS)
ifeq ($(OS),Windows_NT)
  LDLIBS += -lbcrypt
endif

LIB  := $(BUILD_DIR)/libuECC.a
OBJ  := $(BUILD_DIR)/uECC.o
DEPS := uECC.c $(wildcard *.h *.inc)

TESTS := public_key_test_vectors ecdsa_test_vectors test_ecdh test_ecdsa test_rfc6979 test_compute
ifneq ($(UECC_SUPPORT_COMPRESSED_POINT),0)
  TESTS += test_compress
endif
TEST_BINS := $(addprefix $(BUILD_DIR)/test/,$(TESTS))

.PHONY: all test simulators clean

all: $(LIB)

$(OBJ): $(DEPS) | $(BUILD_DIR)
	$(CC) $(ALL_CFLAGS) -c uECC.c -o $@

$(LIB): $(OBJ)
	$(AR) $(ARFLAGS) $@ $<

$(BUILD_DIR)/test/%: test/%.c $(LIB) | $(BUILD_DIR)/test
	$(CC) $(ALL_CFLAGS) $< $(LIB) $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD_DIR) $(BUILD_DIR)/test:
	mkdir -p $@

test: $(TEST_BINS)
	@for bin in $(TEST_BINS); do \
		echo "=== Running $$bin ==="; \
		"$$bin" || exit 1; \
	done

simulators:
	$(MAKE) -C test/simulators

clean:
	rm -rf $(BUILD_DIR)
