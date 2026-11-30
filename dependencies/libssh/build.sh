#!/bin/bash

# Builds libssh (source at ~/libssh, see setup.sh) into ~/libssh-dist/<cross>.
# The 42 build auto-detects that tree (see CMakeLists.txt), so no cmake flags
# are needed afterwards.

TARGET_CPU=$1
TARGET_OS=$2

if [[ ! "${TARGET_CPU}" =~ ^(aarch64|x86_64) ]]; then
echo "Platform ${TARGET_CPU} is not supported"
echo "Expected either aarch64 or x86_64."
exit 1
fi

if [[ ! "${TARGET_OS}" =~ ^(w64\-mingw32|linux\-gnu) ]]; then
echo "Operation sysrem ${TARGET_OS} is not supported"
echo "Expected either w64-mingw32 or linux-gnu."
exit 1
fi

# Cross-building prefix
CROSS=${TARGET_CPU}-${TARGET_OS}

if [ "${TARGET_OS}" == "w64-mingw32" ]; then
SYSTEM_NAME=Windows
if [[ ! $(which ${CROSS}-gcc) ]]; then
echo "Target C compiler ${CROSS}-gcc is not found"
exit 1
fi
if [[ ! $(which ${CROSS}-g++) ]]; then
echo "Target C++ compiler ${CROSS}-g++ is not found"
exit 1
fi
else
SYSTEM_NAME=Linux
fi

if [[ ! $(which cmake) ]]; then
echo "cmake is not installed"
exit 1
fi

if [[ ! $(which make) ]]; then
echo "make is not installed, please install buld-essential package"
exit 1
fi

SRC=${HOME}/libssh
DIST=${HOME}/libssh-dist

if [[ ! -d ${SRC} ]]; then
echo "libssh source not found at ${SRC} - run ./setup.sh first"
exit 1
fi

# Make build directories (outside the 42 checkout)
mkdir -p ${DIST}/${CROSS}-build

# Stage directory
mkdir -p ${DIST}/${CROSS}

# Build libssh (static, server enabled; OpenSSL backend for Windows cross-builds)
cd ${DIST}/${CROSS}-build

if [ "${TARGET_OS}" == "w64-mingw32" ]; then
# OpenSSL cross build produced by dependencies/openssl/build.sh (override with OPENSSL_ROOT_DIR=...)
SCRIPT_DIR=$(cd $(dirname $0) && pwd)
OPENSSL_CROSS=${OPENSSL_ROOT_DIR:-${SCRIPT_DIR}/../openssl/${CROSS}}
if [[ ! -d ${OPENSSL_CROSS} ]]; then
OPENSSL_CROSS=${HOME}/42/dependencies/openssl/${CROSS}
fi
if [[ ! -d ${OPENSSL_CROSS} ]]; then
echo "OpenSSL cross build not found (tried ${SCRIPT_DIR}/../openssl/${CROSS} and ${HOME}/42/dependencies/openssl/${CROSS}); set OPENSSL_ROOT_DIR"
exit 1
fi
cmake ${SRC} \
    -DCMAKE_SYSTEM_NAME=${SYSTEM_NAME} \
    -DCMAKE_C_COMPILER=${CROSS}-gcc \
    -DCMAKE_CXX_COMPILER=${CROSS}-g++ \
    -DCMAKE_INSTALL_PREFIX=${DIST}/${CROSS} \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DWITH_EXAMPLES=OFF \
    -DWITH_TESTING=OFF \
    -DWITH_SERVER=ON \
    -DWITH_GCRYPT=OFF \
    -DWITH_MBEDTLS=OFF \
    -DWITH_ZLIB=OFF \
    -DOPENSSL_ROOT_DIR=${OPENSSL_CROSS} \
    -DOPENSSL_USE_STATIC_LIBS=ON
else
cmake ${SRC} \
    -DCMAKE_SYSTEM_NAME=${SYSTEM_NAME} \
    -DCMAKE_INSTALL_PREFIX=${DIST}/${CROSS} \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DWITH_EXAMPLES=OFF \
    -DWITH_TESTING=OFF \
    -DWITH_SERVER=ON \
    -DWITH_GCRYPT=OFF \
    -DWITH_MBEDTLS=OFF \
    -DWITH_ZLIB=OFF
fi

make -j 4
make install

# Remove build directory
rm -rf ${DIST}/${CROSS}-build

echo "libssh installed to ${DIST}/${CROSS} (the 42 build auto-detects it)"
