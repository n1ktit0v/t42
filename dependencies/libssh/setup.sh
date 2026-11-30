#!/bin/bash

# Clones the libssh source tree into the home directory, so it survives
# deleting the 42 checkout. Build artifacts go to ~/libssh-dist (see build.sh).

if [[ ! $(which git) ]]; then
    echo "git is not installed"
    exit -1
fi

SRC=${HOME}/libssh

if [[ -d ${SRC}/.git ]]; then
    echo "libssh source already present at ${SRC}"
    exit 0
fi

git clone --depth 1 --branch libssh-0.11.2 https://gitlab.com/libssh/libssh-mirror.git ${SRC}
