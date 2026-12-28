# belay build.
#
# Two trees, deliberately separated (BELAY_DESIGN.md §9.1):
#
#   CORE_SRC    portable POSIX C — capture/A, diff/, interp/, policy/, util/.
#               MUST build and pass tests on macOS as well as Linux.
#               It calls the OS only through the platform adapter
#               (src/capture/fsops.h): src/platform/fsops_posix.c plus the
#               one fsops_<os>.c for this host. No #ifdef in capture.
#               Built only when the host is Linux.
#
# `make check` is what CI gates on, on every platform.

CC	?= cc
CFLAGS	?= -O2
# -Werror for the switch family: a missing case over a schema enum is a build
# failure, not a warning nobody reads (audit 2026-10, R1). Every rule uses
# WARN -- release, sanitizer, fuzz and tool builds alike.
WARN	= -Wall -Wextra -std=c11 -Werror=switch -Werror=switch-enum -Werror=implicit-fallthrough
INC	= -Iinclude -Isrc -I$(BUILD)/gen
BUILD	?= build
BIN	= bin/belay

UNAME_S	:= $(shell uname -s)

ifeq ($(UNAME_S),Linux)
PLATFORM_SRC	= src/platform/fsops_posix.c src/platform/fsops_linux.c
else
PLATFORM_SRC	= src/platform/fsops_posix.c src/platform/fsops_macos.c
endif
# macOS: the oldest release the binary starts on (its LC_BUILD_VERSION minos).
# Apple silicon begins at 11.0, and every call belay makes is older (the
# alpha.11 binary's imports, 2026-11-25). Exported, so every compile and link
# here gets it; an API newer than it, used without a check, fails the build.
ifeq ($(UNAME_S),Darwin)
MACOS_MIN	?= 11.0
export MACOSX_DEPLOYMENT_TARGET := $(MACOS_MIN)
WARN	+= -Werror=unguarded-availability
endif
CORE_SRC	= $(wildcard src/util/*.c src/schema/*.c src/capture/*.c src/diff/*.c src/interp/*.c src/policy/*.c) $(PLATFORM_SRC) $(MINIZ_SRC)
CORE_OBJ	= $(CORE_SRC:src/%.c=$(BUILD)/%.o)
SAN_CORE_OBJ	= $(CORE_SRC:src/%.c=$(SAN_BUILD)/%.o)
TOP_SRC		= $(wildcard src/*.c)
# Vendored (NOTICE): miniz's deflate and inflate, for the chunk store's objects
# (src/cli/chunk*.c, test/expect/state-chunks.md). Built without its zip, stdio
# and zlib-style parts.
MINIZ_SRC	= src/vendor/miniz/miniz.c
MINIZ_DEFS	= -DMINIZ_NO_STDIO -DMINIZ_NO_TIME -DMINIZ_NO_ARCHIVE_APIS -DMINIZ_NO_ZLIB_APIS \
		  -DMINIZ_NO_ZLIB_COMPATIBLE_NAMES
CLI_SRC		= $(wildcard src/cli/*.c src/watch/*.c)
CLI_OBJ		= $(CLI_SRC:src/%.c=$(BUILD)/%.o) $(BUILD)/utils.o
SAN_CLI_OBJ	= $(CLI_SRC:src/%.c=$(SAN_BUILD)/%.o) $(SAN_BUILD)/utils.o

# The binary is the CLI and the core, on Linux and on macOS.
SRC	= $(TOP_SRC) $(CLI_SRC) $(CORE_SRC)
OBJ	= $(SRC:src/%.c=$(BUILD)/%.o)
ifeq ($(UNAME_S),Linux)
endif

# One binary per test/test_*.c. The harness is header-only, so each test
# links only the units it exercises.
TEST_SRC	= $(wildcard test/test_*.c)

# Race tests (test/test_races.c) inject failures and changes through a
# decorated platform adapter, so they build and run on every platform.
# test_stress.c needs threads.
TEST_BIN	= $(TEST_SRC:test/%.c=$(BUILD)/test/%)

# Sanitizer builds (§0.4c). Separate object dir so a sanitized object is
# never linked into the release binary.
SAN_FLAGS	= -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1
SAN_BUILD	= $(BUILD)/san
SAN_TEST_BIN	= $(TEST_SRC:test/%.c=$(SAN_BUILD)/test/%)

.PHONY: undo-random replay-test version-test dogfood-test plugin-test e2e all clean test check check-san fuzz bench platform fs-scenarios gen gen-check measure oracle reference lib lint ci-check

all: $(BIN)

# Prints what this platform will build. Useful in CI logs.
platform:
	@echo "uname -s : $(UNAME_S)"
	@$(if $(filter Darwin,$(UNAME_S)),echo "macOS    : $(MACOS_MIN) or later (MACOSX_DEPLOYMENT_TARGET)",true)
	@echo "core     : $(words $(CORE_SRC)) file(s)"
	@echo "tests    : $(words $(TEST_SRC)) file(s)"

# The version this build reports (scripts/version.sh): the header's as it is
# for a release -- a clean tree at the tag v<header's> -- and with git's
# description otherwise, so a development build is never taken for a release.
# Remade every run, replaced only when it differs: what includes it is
# rebuilt only when the version changes.
VERSION_H	= $(BUILD)/gen/belay_build_version.h
$(VERSION_H): FORCE
	@mkdir -p $(dir $@)
	@v=$$(sh scripts/version.sh "$$(sed -n 's/^#define BELAY_VERSION_STRING "\(.*\)"$$/\1/p' include/belay/belay.h)") && \
	  printf '#define BELAY_BUILD_VERSION "%s"\n' "$$v" > $@.new && \
	  { cmp -s $@.new $@ || mv -f $@.new $@; }
$(BUILD)/cli/cli.o $(BUILD)/cli/verify.o $(SAN_BUILD)/cli/cli.o $(SAN_BUILD)/cli/verify.o: $(VERSION_H)
.PHONY: FORCE
FORCE:

$(BUILD)/vendor/miniz/miniz.o $(SAN_BUILD)/vendor/miniz/miniz.o: WARN += $(MINIZ_DEFS)

$(BIN): $(OBJ) | bin
	$(CC) $(CFLAGS) -o $@ $(OBJ)

$(BUILD)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -MMD -MP -c $< -o $@

# Tests: BELAY_TEST_BIN names the binary for the harness's accounting
# (test/belay_test.h); an unused static function is an error, so a TEST whose
# RUN() line was deleted fails the build instead of silently not running.
TEST_FLAGS	= -Itest -Werror=unused-function -DBELAY_TEST_BIN='"$(notdir $@)"'

$(BUILD)/test/%: test/%.c $(CORE_OBJ) $(CLI_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) $(TEST_FLAGS) -MMD -MP -o $@ $< $(CORE_OBJ) $(CLI_OBJ) $(TEST_LDFLAGS)

# The harness's own failure and accounting paths (scripts/selftest.sh).
SELFTEST_BIN	= $(BUILD)/selftest/must_fail $(BUILD)/selftest/must_pass
$(BUILD)/selftest/%: test/selftest/%.c test/belay_test.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) $(TEST_FLAGS) -o $@ $<

# Every harness links the core through this one archive, built in whatever
# BUILD directory it chooses (a fresh one): nothing links "every .o found".
lib: $(BUILD)/libbelay.a
$(BUILD)/libbelay.a: $(CORE_OBJ)
	@rm -f $@
	ar rcs $@ $(CORE_OBJ)

$(SAN_BUILD)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(SAN_FLAGS) $(WARN) $(INC) -MMD -MP -c $< -o $@

$(SAN_BUILD)/test/%: test/%.c $(SAN_CORE_OBJ) $(SAN_CLI_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(SAN_FLAGS) $(WARN) $(INC) $(TEST_FLAGS) -MMD -MP -o $@ $< $(SAN_CORE_OBJ) $(SAN_CLI_OBJ) $(TEST_LDFLAGS)

$(BUILD)/test/test_stress $(SAN_BUILD)/test/test_stress: TEST_LDFLAGS = -pthread

# mkdir_p lives beside the CLI (src/utils.c), outside the core archive; every
# test links it with the CLI's objects (CLI_OBJ).

# The self-test runs first: if the harness or the runner could not report a
# failure, no test result would mean anything. Accounting (test/accounting/):
# the tests each binary ran, and -- when CI sets BELAY_SKIP_PROFILE -- the
# tests it skipped, must match the lists exactly.
test: $(TEST_BIN) $(SELFTEST_BIN)
	@scripts/selftest.sh $(SELFTEST_BIN)
	@BELAY_ACCOUNTING=test/accounting scripts/run-tests.sh $(TEST_BIN)

# The suites that keep a state, once more with every copy in a pack from the
# first (test/packed.c, test/expect/store-packs.md PK-1): no answer may tell.
PACKED_TESTS	= test_cli test_chunk_state test_undo test_watch_cli test_policy test_mark
PACKED_BIN	= $(PACKED_TESTS:%=$(BUILD)/packed/%)
$(BUILD)/packed/%: test/%.c test/packed.c $(CORE_OBJ) $(CLI_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) $(TEST_FLAGS) -o $@ $< test/packed.c $(CORE_OBJ) $(CLI_OBJ) $(TEST_LDFLAGS)
.PHONY: test-packed
test-packed: $(PACKED_BIN)
	@BELAY_ACCOUNTING=test/accounting scripts/run-tests.sh $(PACKED_BIN)

# ASan + UBSan. halt_on_error so a sanitizer report fails the job rather than
# being buried in passing output.
check-san: $(SAN_TEST_BIN)
	@ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
	BELAY_ACCOUNTING=test/accounting scripts/run-tests.sh $(SAN_TEST_BIN)

# A bare `return` in a TEST body, or a helper printing "skipped", reports a
# test as passed without checking anything (scripts/lint-tests.py).
lint:
	@python3 scripts/lint-tests.py $(TEST_SRC)

# The CI workflow gates what it claims to (scripts/check-ci.py).
ci-check:
	@python3 scripts/check-ci.py

check: all lint ci-check gen-check measure test e2e version-test replay-test

# The version a build reports (scripts/version.sh), against real repositories,
# and its PEP 440 spelling for pybelay (PY-D2).
version-test:
	@sh scripts/version-test.sh

# M1's done criterion, end to end through the real binary, unprivileged
# (scripts/e2e.sh). Part of `check`, so every job running it runs this:
# docker (a non-root user) and macos-portable included.
e2e: $(BIN)
	@sh scripts/e2e.sh $(BIN)

# States and bundles between the last release and this build, both ways
# (scripts/compat-test.sh). The release is the one the plugin is pinned to,
# fetched once and held to the pin's sha256; COMPAT_OLD=<a belay binary> takes
# another and needs no network.
.PHONY: compat-test
compat-test: $(BIN)
	@old="$(COMPAT_OLD)"; [ -n "$$old" ] || old=$$(sh scripts/fetch-release.sh $(BUILD)/release) || exit 1; \
	  [ -z "$$old" ] || sh scripts/compat-test.sh "$$old" $(BIN)

# Generated from the schemas in src/schema/ (entry.c, diff_schema.c): the
# specs' tables and rules -- documentation, a freshness check only. `make gen`
# rewrites them; `make gen-check` (part of `check`) fails when one is stale.
# The fuzz target's invariants are hand-written from test/expect/manifest-v1.md
# instead (audit 2026-10, M4), so nothing that checks the code derives from it.
GEN_TOOL	= $(BUILD)/tools/gen_schema
GEN_SPEC	= docs/spec/manifest-v1.md docs/spec/manifest-v2.md docs/spec/manifest-v5.md docs/spec/diff-v1.md \
		  docs/spec/policy-v1.md

$(GEN_TOOL): tools/gen_schema.c $(CORE_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -MMD -MP -o $@ $< $(CORE_OBJ)

gen: $(GEN_TOOL)
	for f in $(GEN_SPEC); do $(GEN_TOOL) spec $$f > $$f.tmp && mv $$f.tmp $$f || exit 1; done

gen-check: $(GEN_TOOL)
	@fail=0; \
	for f in $(GEN_SPEC); do \
		$(GEN_TOOL) spec $$f > $$f.gen || fail=1; diff -u $$f $$f.gen || fail=1; rm -f $$f.gen; \
	done; \
	if [ $$fail = 1 ]; then echo "gen-check: generated files are stale; run make gen"; exit 1; fi; \
	echo "gen-check: generated files are current"

# Fuzz targets (§0.4c). libFuzzer needs clang; `make fuzz CC=clang`.
# FUZZ_SECS bounds each target so CI stays fast.
FUZZ_SRC	= $(wildcard test/fuzz/fuzz_*.c)
FUZZ_BIN	= $(FUZZ_SRC:test/fuzz/%.c=$(BUILD)/fuzz/%)
FUZZ_SECS	?= 30

$(BUILD)/fuzz/%: test/fuzz/%.c $(CORE_SRC)
	@mkdir -p $(dir $@)
	$(CC) -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -g -O1 $(WARN) $(INC) -o $@ $< $(CORE_SRC)

# The watch record's readers take the CLI's sources too (the ledger sits on the state directory).
$(BUILD)/fuzz/fuzz_watch: test/fuzz/fuzz_watch.c $(CORE_SRC) $(CLI_SRC) src/utils.c $(VERSION_H)
	@mkdir -p $(dir $@)
	$(CC) -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -g -O1 $(WARN) $(INC) -o $@ $< $(CORE_SRC) $(CLI_SRC) src/utils.c

# Baseline timing (§10: measured, never a target). Not part of `check`.
BENCH_SRC	= $(wildcard bench/*.c)
BENCH_BIN	= $(BENCH_SRC:bench/%.c=$(BUILD)/bench/%)

$(BUILD)/bench/%: bench/%.c $(CORE_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -MMD -MP -o $@ $< $(CORE_OBJ) $(BENCH_LDFLAGS)

$(BUILD)/bench/spike_torn: BENCH_LDFLAGS = -pthread

# Filesystem scenarios (gap b): run by CI on loopback btrfs, FAT and NFS.
FS_SCEN		= $(BUILD)/fs_scenarios
$(FS_SCEN): test/fs/fs_scenarios.c $(CORE_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ $< $(CORE_OBJ)
fs-scenarios: $(FS_SCEN)

# The measurement driver (bench/measure/README.md). Built by `check`, so it
# keeps compiling on every platform.
MEASURE		= $(BUILD)/bench/measure
$(MEASURE): bench/measure/measure.c $(CORE_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -MMD -MP -o $@ $< $(CORE_OBJ)
measure: $(MEASURE)

# The diff core against a naive reference on a generated corpus of manifest
# pairs (scripts/oracle/). ORACLE_BASES scales the corpus (~15 pairs each).
ORACLE_BASES	?= 200
# The M1.5 hooks on scripted sessions (scripts/dogfood/selftest.sh): needs jq
# and python3. Any date will do: the hooks' clock is portable and a BSD date is
# simulated (decision 131); background-command detection reads /proc (Linux).
# Run by the linux-x86_64 CI job.
dogfood-test: $(BIN)
	@sh scripts/dogfood/selftest.sh $(BIN)

# The Claude Code plugin's wrapper, run as Claude Code runs it (claude-plugin/test.sh).
# Run by the linux-x86_64 CI job.
plugin-test: $(BIN)
	@sh claude-plugin/test.sh $(BIN)

# A mark, a prune and an undo killed at random moments, and the state each leaves
# (GNU's timeout and date: not on macOS).
KILL_ROUNDS ?= 120
.PHONY: kill-test
kill-test: $(BIN)
	@sh test/kill.sh $(abspath $(BIN)) $(KILL_ROUNDS)

# belay undo on random trees and git repositories, against the test's own snapshots
# (test/undo_prop.py, test/expect/undo.md). Run by the linux-x86_64 and macos-portable CI jobs.
UNDO_SEEDS ?= 1-200
UNDO_GIT_SEEDS ?= 1-60
undo-random: $(BIN)
	@python3 -I -B test/undo_prop.py $(abspath $(BIN)) --seeds $(UNDO_SEEDS)
	@python3 -I -B test/undo_prop.py $(abspath $(BIN)) --seeds $(UNDO_GIT_SEEDS) --git

oracle: all
	scripts/oracle/run.sh $(ORACLE_BASES)

# The dpkg and pip interpreters against an independent Python reference on a
# generated corpus (scripts/reference/). The driver sees public headers only.
# REFERENCE_N random cases besides the required cells; REFERENCE_SEED seeds them.
REF_DRIVER	= $(BUILD)/reference/driver
REFERENCE_N	?= 300
REFERENCE_SEED	?= 1
$(REF_DRIVER): scripts/reference/driver.c $(CORE_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) -Iinclude -o $@ $< $(CORE_OBJ)
reference: $(REF_DRIVER)
	BUILD=$(BUILD) scripts/reference/run.sh $(REFERENCE_N) $(REFERENCE_SEED)

# The host reader's union against an independent model of overlayfs written from
# the kernel's documentation and the pin alone (scripts/union-model/, decision 203),
# on generated layer sets. UNION_N sets from UNION_SEED.
UNION_DRIVER	= $(BUILD)/union/driver
UNION_N		?= 300
UNION_SEED	?= 1
$(UNION_DRIVER): scripts/union/driver.c $(CORE_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) -Iinclude -Isrc -o $@ $< $(CORE_OBJ)
.PHONY: union-model
union-model: $(UNION_DRIVER)
	python3 -I -B scripts/union/agree.py $(UNION_DRIVER) $(UNION_N) $(UNION_SEED)
# pybelay (python/): the built binary vendored, its key sets recorded, its API
# and the reward helper tested against it.
.PHONY: pybelay-test
pybelay-test: $(BIN)
	python3 -I python/build_keys.py $(BIN)
	python3 -I -B python/tests/test_pybelay.py

# pybelay.inspect in real Inspect evals: Docker, Inspect and a static $(BIN) needed, so not
# in `check`. PYTHON is one with Inspect installed.
.PHONY: inspect-test
PYTHON ?= python3
inspect-test: $(BIN)
	$(PYTHON) -I python/build_keys.py $(BIN)
	$(PYTHON) -I -B python/tests/test_inspect.py

# The replay's rules (bench/replay/README.md): no downloads, nothing run from a transcript.
replay-test:
	python3 -I -B bench/replay/test_rules.py

# `baseline export` and `verify` against an independent model of policy.v1 written
# from the pins alone (scripts/policy-model/, decision 150). Exits 3 while verify is
# not built. BELAY_BIN overrides the binary; PM_WORKDIR where scenarios are built.
.PHONY: policy-model
policy-model: $(BIN)
	python3 -I -B scripts/policy-model/run.py

# `belay watch patterns` against an independent model of the lists of watch-v1.md
# (the dialect, the built-in rows and their limits, .belay-donttouch), written from the
# pin alone (scripts/watch-model/). Exits 3 while `watch` is not built. BELAY_BIN
# overrides the binary; WM_WORKDIR where scenarios are built.
.PHONY: watch-model
watch-model: $(BIN)
	python3 -I -B scripts/watch-model/run.py

# `belay undo` against an independent model of undo.md, written from the pin alone
# (scripts/undo-model/): random turns in throwaway directories, each undone, redone
# and previewed. BELAY_BIN overrides the binary.
.PHONY: undo-model
undo-model: $(BIN)
	python3 -I -B scripts/undo-model/run.py

# The bound of test/expect/capture-scale.md SC-M2 (test/scale/scale.c): every
# command on generated manifests of SCALE_ENTRIES entries, its heap limited to
# 64 MiB. Writes about 1.5 GB under $(BUILD)/scale and takes minutes, so it is
# not part of `check`; run it after a change to anything that reads a manifest.
SCALE_BIN	= $(BUILD)/scale/scale
SCALE_ENTRIES	?= 2000000
$(SCALE_BIN): test/scale/scale.c $(CORE_OBJ) $(CLI_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -MMD -MP -o $@ $< $(CORE_OBJ) $(CLI_OBJ)
.PHONY: scale-test
scale-test: $(SCALE_BIN) $(BIN)
	$(SCALE_BIN) $(BIN) $(BUILD)/scale/work $(SCALE_ENTRIES)

# The chunk store's objects against an independent reader and structural checker
# written from state-chunks.md alone (scripts/chunk-model/independent.py). The driver
# feeds `belay manifest` output through src/cli/chunk.h's public API; the model
# rebuilds it byte for byte and checks the pin's rules from the bytes. CM_WORKDIR
# is where scratch scopes, stores and logs go.
CHUNK_DRIVER	= $(BUILD)/chunk-model/drive
$(CHUNK_DRIVER): scripts/chunk-model/drive.c $(CORE_OBJ) $(CLI_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ $< $(CORE_OBJ) $(CLI_OBJ)
.PHONY: chunk-model
chunk-model: $(CHUNK_DRIVER) $(BIN)
	python3 -I -B scripts/chunk-model/run.py $(CHUNK_DRIVER) $(BIN)

# The release criteria of chunk manifests (test/expect/state-chunks.md RC-1 to RC-3): today's
# release (CC_BASELINE, a belay binary built from the last tag) and the candidate on scope (a),
# CC_TREE copied, and (b), a synthetic tree of CC_ENTRIES made under CC_WORK (about 1.7 GB at
# 500,000). One table, pass or fail a row; minutes a step at 500,000, so not part of `check`.
CC_CANDIDATE	?= $(BIN)
CC_ENTRIES	?= 500000
CC_ROUNDS	?= 8
CC_SCOPES	?= a,b
.PHONY: chunk-criteria
chunk-criteria: $(BIN)
	@test -n "$(CC_BASELINE)" && test -n "$(CC_TREE)" && test -n "$(CC_WORK)" || \
	  { echo "make chunk-criteria CC_BASELINE=<today's release's belay> CC_TREE=<scope (a)> CC_WORK=<scratch directory>" \
	         "[CC_TREE_MADE=<how (a) was made>] [CC_ENTRIES=500000] [CC_ROUNDS=8] [CC_SCOPES=a,b]" >&2; exit 2; }
	python3 -I -B scripts/chunk-criteria/criteria.py --baseline "$(CC_BASELINE)" --candidate "$(CC_CANDIDATE)" \
	  --tree "$(CC_TREE)" --tree-made "$(CC_TREE_MADE)" --work "$(CC_WORK)" --entries $(CC_ENTRIES) \
	  --rounds $(CC_ROUNDS) --scopes $(CC_SCOPES)

bench: $(BENCH_BIN)
	@echo "built: $(BENCH_BIN)"

# A target's seeds, written from the formats' documentation, are in
# test/fuzz/seeds/<target>/ when it has any; the run's own finds go to a
# scratch corpus, never back into the tree.
fuzz: $(FUZZ_BIN)
	@for f in $(FUZZ_BIN); do \
		n=$$(basename $$f); seeds=test/fuzz/seeds/$$n; corpus=$(BUILD)/fuzz/corpus-$$n; \
		mkdir -p $$corpus; \
		echo "== $$f ($(FUZZ_SECS)s)"; \
		if [ -d $$seeds ]; then set -- $$corpus $$seeds; else set -- $$corpus; fi; \
		$$f -max_total_time=$(FUZZ_SECS) -print_final_stats=1 "$$@" || exit 1; \
	done

# A WASI build (test/expect/platform-wasi.md WA-B1): wasm32-wasip1, with the
# wasi-sdk named by WASI_SDK, from a native build's sources but the platform
# adapter -- src/platform/fsops_wasi.c in its place -- and wasi/ (what WASI
# preview 1 leaves out). Nothing here is part of a native build or of `check`.
WASI_SDK	?= /opt/wasi-sdk
WASM_BUILD	= $(BUILD)/wasm
WASM		= $(WASM_BUILD)/belay.wasm
WASM_CC		= $(WASI_SDK)/bin/clang --target=wasm32-wasip1 --sysroot=$(WASI_SDK)/share/wasi-sysroot
WASM_DEFS	= -Wno-missing-field-initializers -Iwasi/include -include wasi_compat.h -D_WASI_EMULATED_MMAN -D_WASI_EMULATED_SIGNAL \
		  -D_WASI_EMULATED_PROCESS_CLOCKS -D_WASI_EMULATED_GETPID -DBELAY_KEEP_TOTAL_DEFAULT=0
WASM_LIBS	= -lwasi-emulated-mman -lwasi-emulated-signal -lwasi-emulated-process-clocks -lwasi-emulated-getpid
# --wrap: every open and openat goes through fsops_wasi.c's no-follow check (WA-H4).
WASM_LDFLAGS	= -Wl,-z,stack-size=4194304 -Wl,--initial-memory=16777216 -Wl,--wrap=open -Wl,--wrap=openat
WASM_SRC	= $(TOP_SRC) $(CLI_SRC) $(filter-out $(PLATFORM_SRC),$(CORE_SRC)) src/platform/fsops_posix.c \
		  src/platform/fsops_wasi.c $(wildcard wasi/*.c)
WASM_OBJ	= $(WASM_SRC:%.c=$(WASM_BUILD)/%.o)
WASM_DRIVE	= $(WASM_BUILD)/drive.wasm
NATIVE_DRIVE	= $(BUILD)/wasi/drive
NODE		?= node

.PHONY: wasm wasm-check
wasm: $(WASM)

$(WASM_BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(WASM_CC) $(CFLAGS) $(WARN) $(INC) $(WASM_DEFS) -MMD -MP -c $< -o $@
$(WASM_BUILD)/src/vendor/miniz/miniz.o: WARN += $(MINIZ_DEFS)
$(WASM_BUILD)/src/cli/cli.o $(WASM_BUILD)/src/cli/verify.o: $(VERSION_H)

$(WASM): $(WASM_OBJ)
	$(WASM_CC) $(CFLAGS) $(WASM_LDFLAGS) -o $@ $(WASM_OBJ) $(WASM_LIBS)

# A Windows build (test/expect/platform-windows.md WN-B1): the same sources over win/, a small POSIX layer on NT,
# with src/platform/fsops_win.c for the adapter. WIN_CC: a mingw-w64 compiler, on Windows or crossing to it.
# Nothing here is part of a native build or of `check`.
WIN_CC		?= x86_64-w64-mingw32-gcc
WIN_BUILD	= $(BUILD)/win
WIN_BIN		= $(WIN_BUILD)/belay.exe
WIN_DEFS	= -Iwin/include -include belay_win.h
WIN_LIBS	= -municode -static -Wl,--stack,8388608 -lntdll -lbcrypt
WIN_WARN	= -Wno-format -Wno-format-extra-args	# gcc judges printf by Microsoft's there; every other build checks them
WIN_TEST_LIBS	= $(WIN_LIBS) -Wl,--allow-multiple-definition	# a test's own fsync before the layer's
WIN_LAYER	= $(patsubst %.c,$(WIN_BUILD)/%.o,$(wildcard win/*.c))
WIN_SRC		= $(TOP_SRC) $(CLI_SRC) $(filter-out $(PLATFORM_SRC),$(CORE_SRC)) src/platform/fsops_posix.c src/platform/fsops_win.c
WIN_OBJ		= $(WIN_SRC:%.c=$(WIN_BUILD)/%.o)
WIN_LIB_OBJ	= $(filter-out $(WIN_BUILD)/src/main.o,$(WIN_OBJ)) $(WIN_LAYER)
WIN_TEST_BIN	= $(TEST_SRC:test/%.c=$(WIN_BUILD)/test/%.exe) $(WIN_BUILD)/test/test_windows.exe

.PHONY: windows windows-tests
windows: $(WIN_BIN)
windows-tests: $(WIN_TEST_BIN)

$(WIN_LAYER): $(WIN_BUILD)/win/%.o: win/%.c
	@mkdir -p $(dir $@)
	$(WIN_CC) $(CFLAGS) -std=gnu11 -Wall -Wextra -Iwin/include -MMD -MP -c $< -o $@
$(WIN_OBJ): $(WIN_BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(WIN_CC) $(CFLAGS) $(WARN) $(WIN_WARN) $(INC) $(WIN_DEFS) -MMD -MP -c $< -o $@
$(WIN_BUILD)/src/vendor/miniz/miniz.o: WARN += $(MINIZ_DEFS)
$(WIN_BUILD)/src/cli/cli.o $(WIN_BUILD)/src/cli/verify.o: $(VERSION_H)
$(WIN_BIN): $(WIN_OBJ) $(WIN_LAYER)
	$(WIN_CC) $(CFLAGS) -o $@ $^ $(WIN_LIBS)
$(WIN_BUILD)/test/%.exe: test/%.c $(WIN_LIB_OBJ) $(WIN_BUILD)/test/win/compat.o
	@mkdir -p $(dir $@)
	$(WIN_CC) $(CFLAGS) $(WARN) $(WIN_WARN) $(INC) $(WIN_DEFS) -Itest/win/include -include test_compat.h -Itest -DBELAY_TEST_BIN='"$*"' -o $@ $^ $(WIN_TEST_LIBS)
$(WIN_BUILD)/test/test_windows.exe: test/win/test_windows.c $(WIN_LIB_OBJ) $(WIN_BUILD)/test/win/compat.o
	@mkdir -p $(dir $@)
	$(WIN_CC) $(CFLAGS) $(WARN) $(WIN_WARN) $(INC) $(WIN_DEFS) -Itest/win/include -include test_compat.h -Itest -DBELAY_TEST_BIN='"test_windows"' -o $@ $^ $(WIN_LIBS)
$(WIN_BUILD)/test/win/compat.o: test/win/compat.c test/win/include/test_compat.h
	@mkdir -p $(dir $@)
	$(WIN_CC) $(CFLAGS) $(WARN) $(INC) $(WIN_DEFS) -Itest/win/include -c $< -o $@

# test/wasi/drive.c, both ways: the hooks and index builder the tests need.
$(WASM_DRIVE): test/wasi/drive.c $(filter-out %/src/main.o,$(WASM_OBJ))
	$(WASM_CC) $(CFLAGS) $(WARN) $(INC) $(WASM_DEFS) $(WASM_LDFLAGS) -o $@ $^ $(WASM_LIBS)
$(NATIVE_DRIVE): test/wasi/drive.c $(CORE_OBJ) $(CLI_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ $^

# The pin's tests under node:wasi (test/wasi/run.mjs), beside the native binary.
# WA-R4's needs `unshare -rm` (a user namespace mounting a tmpfs).
# The independent models run over the WASI build: the models unchanged, their drivers (the
# chunk model's drive.c, the oracle's driver.c) built for wasm32-wasip1, everything run under
# node:wasi through the model's own wasi.mjs. Where the WASI build differs (platform-wasi.md)
# the runners take the expectation from the pin's row. Not part of `check`.
CM_DRIVE_WASM	= $(WASM_BUILD)/chunk-model/drive.wasm
ORACLE_DRIVER_WASM = $(WASM_BUILD)/oracle/driver.wasm
$(CM_DRIVE_WASM): scripts/chunk-model/drive.c $(filter-out %/src/main.o,$(WASM_OBJ))
	@mkdir -p $(dir $@)
	$(WASM_CC) $(CFLAGS) $(WARN) $(INC) $(WASM_DEFS) $(WASM_LDFLAGS) -o $@ $^ $(WASM_LIBS)
$(ORACLE_DRIVER_WASM): scripts/oracle/driver.c $(filter-out %/src/main.o,$(WASM_OBJ))
	@mkdir -p $(dir $@)
	$(WASM_CC) $(CFLAGS) $(WARN) $(INC) $(WASM_DEFS) $(WASM_LDFLAGS) -o $@ $^ $(WASM_LIBS)
.PHONY: chunk-model-wasi oracle-wasi watch-model-wasi
chunk-model-wasi: $(CM_DRIVE_WASM) $(WASM) $(BIN)
	python3 -I -B scripts/chunk-model/run_wasi.py $(NODE) $(CM_DRIVE_WASM) $(WASM) $(BIN)
oracle-wasi: $(ORACLE_DRIVER_WASM) $(WASM)
	NODE=$(NODE) BELAY_WASM=$(WASM) scripts/oracle/run_wasi.sh $(ORACLE_DRIVER_WASM) $(ORACLE_BASES)

watch-model-wasi: $(WASM)
	python3 -I -B scripts/watch-model/run_wasi.py $(NODE) $(WASM)

wasm-check: $(WASM) $(WASM_DRIVE) $(NATIVE_DRIVE) $(BIN)
	@NODE=$(NODE) BELAY=$(BIN) BELAY_WASM=$(WASM) DRIVE=$(NATIVE_DRIVE) DRIVE_WASM=$(WASM_DRIVE) \
	  python3 -I -B test/wasi/test_wasi.py $(WASM_TESTS)

bin:
	mkdir -p $@

clean:
	rm -rf $(BUILD) $(BIN)

-include $(shell find $(BUILD) -name '*.d' 2>/dev/null)
