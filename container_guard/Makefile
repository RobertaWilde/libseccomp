CC ?= cc
CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra -Werror -Iinclude
LDFLAGS ?= -ldl -lpthread
BUILD := build

SRC := src/container_guard.c
HEADER := include/container_guard.h

all: $(BUILD)/libcontainer_guard.a $(BUILD)/test_container_guard \
	$(BUILD)/stress_concurrent $(BUILD)/runtime_example

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/container_guard.o: $(SRC) $(HEADER) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/libcontainer_guard.a: $(BUILD)/container_guard.o
	$(AR) rcs $@ $<

$(BUILD)/test_container_guard: tests/test_container_guard.c \
		$(BUILD)/libcontainer_guard.a $(HEADER)
	$(CC) $(CFLAGS) $< $(BUILD)/libcontainer_guard.a $(LDFLAGS) -o $@

$(BUILD)/stress_concurrent: tests/stress_concurrent.c \
		$(BUILD)/libcontainer_guard.a $(HEADER)
	$(CC) $(CFLAGS) $< $(BUILD)/libcontainer_guard.a $(LDFLAGS) -o $@

$(BUILD)/runtime_example: examples/runtime_integration.c \
		$(BUILD)/libcontainer_guard.a $(HEADER)
	$(CC) $(CFLAGS) $< $(BUILD)/libcontainer_guard.a $(LDFLAGS) -o $@

test: $(BUILD)/test_container_guard
	$(BUILD)/test_container_guard

stress: $(BUILD)/stress_concurrent
	$(BUILD)/stress_concurrent

demo: $(BUILD)/runtime_example
	$(BUILD)/runtime_example

asan: | $(BUILD)
	$(CC) $(CFLAGS) -fsanitize=address,undefined -fno-omit-frame-pointer \
		tests/test_container_guard.c $(SRC) $(LDFLAGS) -o $(BUILD)/test_asan
	CG_TEST_SKIP_LIVE=1 ASAN_OPTIONS=detect_leaks=0 $(BUILD)/test_asan

tsan: | $(BUILD)
	$(CC) $(CFLAGS) -fsanitize=thread -fno-omit-frame-pointer \
		tests/stress_concurrent.c $(SRC) $(LDFLAGS) -o $(BUILD)/stress_tsan
	$(BUILD)/stress_tsan

acceptance: all test stress demo
	@echo CONTAINER_GUARD_ACCEPTANCE_OK

clean:
	rm -rf $(BUILD)

.PHONY: all test stress demo asan tsan acceptance clean
