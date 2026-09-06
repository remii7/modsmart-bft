#!/bin/bash

if [[ ! -d ./modsmart-rs ]]; then
    echo "Failed: you need to move to the parent directory of modsmart-rs"
    exit 1
fi

docker network create --subnet=192.0.2.0/24 kvnet
docker buildx build \
    -t modsmart-kv \
    -f ./modsmart-rs/modsmart/examples/kv/containers/build.Dockerfile .
