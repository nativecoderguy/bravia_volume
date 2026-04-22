CC      = cc
CFLAGS  = -Wall -Wextra -Os
LDFLAGS = -lpthread -lssl -lcrypto

# Auto-detect Homebrew OpenSSL (arm64 or x86_64)
BREW_SSL_ARM := /opt/homebrew/opt/openssl@3
BREW_SSL_X86 := /usr/local/opt/openssl@3
ifneq ($(wildcard $(BREW_SSL_ARM)/include),)
    CFLAGS  += -I$(BREW_SSL_ARM)/include
    LDFLAGS += -L$(BREW_SSL_ARM)/lib
else ifneq ($(wildcard $(BREW_SSL_X86)/include),)
    CFLAGS  += -I$(BREW_SSL_X86)/include
    LDFLAGS += -L$(BREW_SSL_X86)/lib
endif

TARGET = bravia_volume
SRC    = bravia_volume.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
	-strip $@

clean:
	rm -f $(TARGET)

.PHONY: all clean
