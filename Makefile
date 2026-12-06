CC      ?= clang
CFLAGS  ?= -O2 -Wall -Wextra -fobjc-arc -fvisibility=hidden -arch arm64 -arch x86_64
LDFLAGS = -Wl,-adhoc_codesign
FRAMEWORKS = -framework Foundation -framework OSAKit
TARGET  = muon.dylib

all: $(TARGET)

# Link, then ad-hoc sign explicitly with a stable identifier (replacing the
# linker's own ad-hoc signature, whose identifier is just the file name).
$(TARGET): muon.m
	$(CC) -dynamiclib $(CFLAGS) $(LDFLAGS) $(FRAMEWORKS) -o $@ $<
	@codesign --force --sign - --identifier muon $@
	@codesign -dv $@ 2>&1 | sed -n '2p;4p'

clean:
	rm -f $(TARGET)

.PHONY: all clean
