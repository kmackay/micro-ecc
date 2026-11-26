# Build all custom cycle-accurate simulators for micro-ecc testing and benchmarking.
CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
BUILD_DIR ?= build

BINS := \
	$(BUILD_DIR)/avr_full_sim \
	$(BUILD_DIR)/avr_prof_sim \
	$(BUILD_DIR)/avr_isr_sim \
	$(BUILD_DIR)/msp430sim \
	$(BUILD_DIR)/pic18sim \
	$(BUILD_DIR)/pic24sim \
	$(BUILD_DIR)/pic33asim

.PHONY: all clean

all: $(BINS)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/avr_full_sim: avr/avr_full_sim.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD_DIR)/avr_prof_sim: avr/avr_prof_sim.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD_DIR)/avr_isr_sim: avr/avr_isr_sim.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD_DIR)/msp430sim: msp430/msp430sim.c msp430/msp430sim_core.inc msp430/msp430x.inc msp430/msp430x_core.inc | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ msp430/msp430sim.c

$(BUILD_DIR)/pic18sim: pic18/pic18sim.c pic18/pic18_devices.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ pic18/pic18sim.c

$(BUILD_DIR)/pic24sim: pic24/pic24sim.c pic24/pic24sim_device.inc pic24/pic24sim_dsp.inc pic24/pic24_devices.h pic24/pic24_sfr_por.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Wno-sign-compare -fno-strict-aliasing -o $@ pic24/pic24sim.c

$(BUILD_DIR)/pic33asim: pic33a/pic33asim.c pic33a/pic33asim_decode.inc pic33a/pic33asim_pats.inc pic33a/p33a_devices.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Wno-missing-field-initializers -o $@ pic33a/pic33asim.c

clean:
	rm -rf $(BUILD_DIR)
