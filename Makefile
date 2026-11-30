CXX      ?= g++
# C++20 because Remise's types.hpp (used unchanged) needs it, as in Remise's own Makefile.
CXXFLAGS ?= -std=c++20 -O2 -march=native -Wall -Wextra -Wno-ignored-attributes -Wno-unused-result
INCLUDES  = -I. -Impc-prf/include -Iremise
# libsodium: the local build of mpc-prf (make deps, no sudo) if there is one, otherwise
# the system's (pkg-config also finds Homebrew installs on macOS).
DEPS := $(CURDIR)/mpc-prf/deps
ifneq ($(wildcard $(DEPS)/lib/libsodium.a),)
SODIUM_CFLAGS := -I$(DEPS)/include
SODIUM_LIBS   := $(DEPS)/lib/libsodium.a
else
SODIUM_CFLAGS := $(shell pkg-config --cflags libsodium 2>/dev/null)
SODIUM_LIBS   := $(shell pkg-config --libs libsodium 2>/dev/null || echo -lsodium)
endif
INCLUDES += $(SODIUM_CFLAGS)
LIBS      = -lgmpxx -lgmp -lcrypto $(SODIUM_LIBS) -pthread

# A clear message instead of "sodium.h: No such file or directory"
ifeq ($(filter deps clean,$(MAKECMDGOALS)),)
HAVE_SODIUM := $(shell printf '\043include <sodium.h>\nint main(){return sodium_init();}' | $(CXX) -x c++ $(SODIUM_CFLAGS) - -x none -o /dev/null $(SODIUM_LIBS) 2>/dev/null && echo yes)
ifneq ($(HAVE_SODIUM),yes)
$(error libsodium is missing. Without sudo: run "make deps" (builds it inside mpc-prf/deps). With sudo: Ubuntu/Debian "sudo apt install libsodium-dev", Fedora "sudo dnf install libsodium-devel", macOS "brew install libsodium pkg-config")
endif
endif
HEADERS   = $(wildcard bb/*.h) $(wildcard remise/*.h remise/*.hpp) $(wildcard mpc-prf/include/*/*.h)

all: parry parry_client test_bb

parry: src/parry.cpp src/bench.h $(HEADERS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $< -o $@ $(LIBS)

parry_client: src/client.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $< -o $@ $(LIBS)

test_bb: tests/test_bb.cpp mpc-prf/tests/harness.h src/bench.h $(HEADERS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -Impc-prf/tests -Isrc $< -o $@ $(LIBS)

# unit tests of the bulletin board (each test runs S0 and S1 as two processes)
test: test_bb
	./test_bb

# the real binaries: honest runs, and one cheating server per case
phase-test: parry parry_client
	bash tests/phase_tests.sh

# the whole bulletin board once, small sizes; the last line must be CHECK OK
demo: parry parry_client
	bash Script/run_demo.sh

# the MPC-PRF on its own (its own tests and benchmark)
mpcprf:
	$(MAKE) -C mpc-prf

clean:
	rm -f parry parry_client test_bb
	rm -rf test_run results p0.log p1.log

# builds libsodium into mpc-prf/deps (no sudo needed)
deps:
	$(MAKE) -C mpc-prf deps

.PHONY: deps all test phase-test demo mpcprf clean
