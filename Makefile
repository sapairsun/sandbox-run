OS := $(shell uname -s)
CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic
LDFLAGS ?=

BUILD_DIR := build
TEST_BIN_DIR := $(BUILD_DIR)/tests
BIN := $(BUILD_DIR)/sanbox-run
ARGDUMP := $(TEST_BIN_DIR)/argdump
MEMHOG := $(TEST_BIN_DIR)/memhog

.PHONY: all linux clean docker-image docker-build docker-test test test-linux

ifeq ($(OS),Linux)
all: linux
test: test-linux
else
all: docker-build
test: docker-test
endif

linux: $(BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(TEST_BIN_DIR):
	mkdir -p $(TEST_BIN_DIR)

$(BIN): src/sanbox-run.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(ARGDUMP): tests/fixtures/argdump.c | $(TEST_BIN_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(MEMHOG): tests/fixtures/memhog.c | $(TEST_BIN_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

test-linux: $(BIN) $(ARGDUMP) $(MEMHOG)
	bash tests/test.sh

docker-image:
	docker build -t sanbox-run-dev .

docker-build: docker-image
	docker run --rm -v "$(CURDIR)":/work -w /work sanbox-run-dev bash -lc 'make clean && make linux'

docker-test: docker-image
	docker run --rm --privileged -e SANBOX_ALLOW_CGROUP_EVICT=1 -v "$(CURDIR)":/work -w /work sanbox-run-dev bash -lc 'make clean && make test-linux'

clean:
	rm -rf $(BUILD_DIR) tests/output.bin
