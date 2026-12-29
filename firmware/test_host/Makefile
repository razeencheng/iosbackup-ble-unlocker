CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2 -I../main
SRCS = test_main.c \
       ../main/json_lite.c \
       ../main/crypto_split.c \
       ../main/fuse_nvs.c \
       ../main/hid_keymap.c \
       ../main/ble_policy.c \
       ../main/btn_policy.c

.PHONY: test clean

test: test_runner
	./test_runner

test_runner: $(SRCS) unity_mini.h ../main/app_types.h ../main/crypto_split.h ../main/fuse_nvs.h ../main/hid_keymap.h ../main/ble_policy.h ../main/btn_policy.h ../main/json_lite.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	rm -f test_runner
