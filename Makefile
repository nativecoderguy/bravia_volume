CC      = cc
CFLAGS  = -Wall -Wextra -O2
LDFLAGS = -lcurl -lpthread

TARGET  = bravia_volume
SRC     = bravia_volume.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
