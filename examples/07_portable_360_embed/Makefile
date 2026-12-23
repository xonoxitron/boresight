CC      ?= gcc
CFLAGS  ?= -O3 -std=c99 -Wall -Wextra
LDFLAGS ?= -lm
TARGET  := c_arag_vector_search
ARAG    ?= ../../data/portable/latest/vectors/asmie_rag_v1.bin

.PHONY: all run clean

all: $(TARGET)

$(TARGET): c_arag_vector_search.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

run: $(TARGET)
	./$(TARGET) $(ARAG) reports 341876 8 50

clean:
	rm -f $(TARGET)
