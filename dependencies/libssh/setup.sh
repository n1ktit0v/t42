#!/bin/bash

if [[ ! $(which git) ]]; then
    echo "git is not installed"
    exit -1
fi

git clone --depth 1 --branch libssh-0.10.6 https://gitlab.com/libssh/libssh-mirror.git libssh
