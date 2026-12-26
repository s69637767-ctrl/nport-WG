# SPDX-License-Identifier: Apache-2.0
#
# Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.

BUILDDIR ?= $(CURDIR)/build
DESTDIR ?= $(CURDIR)/out

NDK_GO_ARCH_MAP_x86 := 386
NDK_GO_ARCH_MAP_x86_64 := amd64
NDK_GO_ARCH_MAP_arm := arm
NDK_GO_ARCH_MAP_arm64 := arm64
NDK_GO_ARCH_MAP_mips := mipsx
NDK_GO_ARCH_MAP_mips64 := mips64x

comma := ,
empty :=
space := $(empty) $(empty)
escpath = $(subst $(space),\$(space),$(1))
DESTDIR_ESC := $(call escpath,$(DESTDIR))
BUILDDIR_ESC := $(call escpath,$(BUILDDIR))
CLANG_FLAGS := --target=$(TARGET) --sysroot=$(SYSROOT)
export CGO_CFLAGS := $(CLANG_FLAGS) $(subst -mthumb,-marm,$(CFLAGS))
export CGO_LDFLAGS := $(CLANG_FLAGS) $(patsubst -Wl$(comma)--build-id=%,-Wl$(comma)--build-id=none,$(LDFLAGS)) -Wl,-soname=libwg-go.so
export GOARCH := $(NDK_GO_ARCH_MAP_$(ANDROID_ARCH_NAME))
export GOOS := android
export CGO_ENABLED := 1

GO_VERSION := 1.27.5
GO_PLATFORM := $(shell uname -s | tr '[:upper:]' '[:lower:]')-$(NDK_GO_ARCH_MAP_$(shell uname -m))
GO_TARBALL := go$(GO_VERSION).$(GO_PLATFORM).tar.gz
GO_HASH_darwin-amd64 := 830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597
GO_HASH_darwin-arm64 := fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0
GO_HASH_linux-amd64 := 174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91

default: $(DESTDIR_ESC)/libwg-go.so

$(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL):
	mkdir -p "$(dir $@)"
	flock "$@.lock" -c ' \
	[ -f "$@" ] && exit 0; \
	curl -o "$@.tmp" "https://dl.google.com/go/$(GO_TARBALL)" && \
	echo "$(GO_HASH_$(GO_PLATFORM))  $@.tmp" | sha256sum -c && \
	mv "$@.tmp" "$@"'

$(BUILDDIR_ESC)/go-$(GO_VERSION)/.prepared: $(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL)
	mkdir -p "$(BUILDDIR)/go-$(GO_VERSION)/"
	flock "$(BUILDDIR)/go-$(GO_VERSION)/.prepared.lock" -c ' \
	[ -f "$(BUILDDIR)/go-$(GO_VERSION)/.prepared" ] && exit 0; \
	tar -C "$(BUILDDIR)/go-$(GO_VERSION)/" --strip-components=1 -xzf "$<" && \
	patch -p1 -f -N -r- -d "$(BUILDDIR)/go-$(GO_VERSION)/" < goruntime-boottime-over-monotonic.diff && \
	touch "$(BUILDDIR)/go-$(GO_VERSION)/.prepared"'

$(DESTDIR_ESC)/libwg-go.so: export PATH := $(BUILDDIR)/go-$(GO_VERSION)/bin/:$(PATH)
GO_SOURCES := $(shell find . \( -name '*.go' -o -name '*.c' -o -name '*.h' \) -not -path './build/*') go.mod go.sum usque/go.mod usque/go.sum

$(DESTDIR_ESC)/libwg-go.so: $(BUILDDIR_ESC)/go-$(GO_VERSION)/.prepared $(GO_SOURCES)
	go build -tags linux -ldflags="-X github.com/amnezia-vpn/amneziawg-go/v3/ipc.socketDirectory=/data/data/$(ANDROID_PACKAGE_NAME)/cache/wireguard -buildid=" -v -trimpath -buildvcs=false -o "$@" -buildmode c-shared

.DELETE_ON_ERROR:
