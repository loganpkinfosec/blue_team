# Build:  make        (kp.ko lands in build/)
# Load:   sudo insmod build/kp.ko
# Source is in src/; src/Kbuild names the module.
KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/src MO=$(CURDIR)/build modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/src MO=$(CURDIR)/build clean
