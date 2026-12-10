CC = x86_64-w64-mingw32-gcc
CFLAGS = -I ./
DEPLOY = ./iisniper.x64.o

all: deploy

iisniper.o: iisniper.c
	$(CC) -c -o $@ $< $(CFLAGS)

deploy: iisniper.o
	cp iisniper.o $(DEPLOY)
	@echo "Deployed $$(wc -c < $(DEPLOY)) bytes to $(DEPLOY)"

clean:
	rm -f iisniper.o

.PHONY: all deploy clean
