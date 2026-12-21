# Theos Makefile for building libonp.dylib for iOS (ARM64 / ARM64e)
TARGET := iphone:clang:latest:14.0
ARCHS := arm64 arm64e

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = libonp

libonp_FILES = \
    OnpBridge.mm \
    ../src/onp_core.cpp \
    ../src/sha256.c \
    ../src/monocypher.c \
    ../src/monocypher-ed25519.c

libonp_CFLAGS = -I../include -I../src -O3
libonp_CXXFLAGS = -std=c++17 -fvisibility=hidden
libonp_FRAMEWORKS = Foundation Security
libonp_INSTALL_PATH = /usr/lib

include $(THEOS_MAKE_PATH)/library.mk
