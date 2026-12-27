CLANG = clang
CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86

HOST_CFLAGS := -std=gnu11 -O2 -Wall -Wextra -Werror

BPF_OBJ = bpf/xdp_collector.o
GO_BIN = bin/collector
C_TEST_BIN = bin/packet_parser_test
EVENT_GENERATOR = bin/event_generator
EVENT_FIXTURE = bin/packet_event.bin

.PHONY: all bpf build clean test-c generate-event

all: bpf build

bpf: $(BPF_OBJ)

$(BPF_OBJ): bpf/xdp_collector.c bpf/xdp_collector.h bpf/packet_parser.h
	$(CLANG) $(CFLAGS) -c $< -o $@

# for offline dependecies use go build -o $(GO_BIN) -mod=vendor ./cmd/collector
build:
	go generate ./internal/ebpf
	mkdir -p bin
	go build -o $(GO_BIN) ./cmd/collector


# Run C packet parser tests
test-c: $(C_TEST_BIN)
	./$(C_TEST_BIN)

$(C_TEST_BIN): bpf/tests/packet_parser_test.c \
              bpf/tests/packet_fixtures.h \
              bpf/packet_parser.h \
              bpf/xdp_collector.h
	mkdir -p bin
	$(CLANG) $(HOST_CFLAGS) -Ibpf $< -o $@

# Generate a binary packet_event using the actual C struct
generate-event: $(EVENT_GENERATOR)
	mkdir -p bin
	./$(EVENT_GENERATOR) > $(EVENT_FIXTURE)
	@echo "Generated $(EVENT_FIXTURE)"
	@wc -c $(EVENT_FIXTURE)

$(EVENT_GENERATOR): bpf/tests/event_generator.c bpf/xdp_collector.h
	mkdir -p bin
	$(CLANG) $(HOST_CFLAGS) -Ibpf $< -o $@

clean:
	rm -f $(BPF_OBJ)
	rm -f $(GO_BIN)
	rm -f $(C_TEST_BIN)
	rm -f $(EVENT_GENERATOR)
	rm -f $(EVENT_FIXTURE)
	rm -f internal/ebpf/xdp_bpf*.go internal/ebpf/xdp_bpf*.o
	rm -f bin/packet_parser_test_sanitized
	rm -f bin/kernel_parser_test
	rm -f bin/abi_fixture_generator

.PHONY: test-c-sanitize

test-c-sanitize:
	mkdir -p bin
	clang -std=gnu11 -O1 -g \
		-Wall -Wextra -Werror \
		-fsanitize=address,undefined \
		-fno-sanitize-recover=all \
		-fno-omit-frame-pointer \
		-Ibpf \
		bpf/tests/packet_parser_test.c \
		-o bin/packet_parser_test_sanitized
	./bin/packet_parser_test_sanitized

.PHONY: build-test-kernel test-kernel

build-test-kernel: bpf
	mkdir -p bin
	clang -std=gnu11 -O2 -g \
		-Wall -Wextra -Werror \
		-Ibpf \
		$$(pkg-config --cflags libbpf) \
		bpf/tests/kernel_parser_test.c \
		-o bin/kernel_parser_test \
		$$(pkg-config --libs libbpf)

test-kernel: build-test-kernel
	sudo ./bin/kernel_parser_test

ABI_FIXTURE_GENERATOR := bin/abi_fixture_generator
ABI_FIXTURE_DIR := internal/packet/testdata

.PHONY: generate-abi-fixtures

generate-abi-fixtures: $(ABI_FIXTURE_GENERATOR)
	mkdir -p $(ABI_FIXTURE_DIR)
	./$(ABI_FIXTURE_GENERATOR) $(ABI_FIXTURE_DIR)

$(ABI_FIXTURE_GENERATOR): bpf/tests/abi_fixture_generator.c bpf/xdp_collector.h
	mkdir -p bin
	$(CLANG) $(HOST_CFLAGS) -Ibpf $< -o $@

.PHONY: logging-test validate-logging

logging-test:
	mkdir -p bin
	go build -o bin/logging-test ./cmd/logging-test

validate-logging:
	bash scripts/validation/run_logging_validation.sh