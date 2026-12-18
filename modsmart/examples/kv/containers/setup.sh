#!/bin/bash

ROOT="modsmart-bft"

if [[ ! -d ./$ROOT ]]; then
    echo "Failed: you need to move to the parent directory of $ROOT"
    exit 1
fi

docker network create --subnet=192.0.2.0/24 kvnet
docker buildx build \
    -t modsmart-kv \
    -f ./$ROOT/modsmart/examples/kv/containers/build.Dockerfile \
    --build-arg root=$ROOT .
