#!/bin/bash

ROLE=$1
ID=$2
CONFIG_PATH="modsmart/examples/kv/config"
NETWORK="kvnet"
NAME="modsmart-kv-${ROLE}${ID}"

if [[ "$ROLE" == "client" ]]; then
    PRIVATE_KEY_PATH="${CONFIG_PATH}/keys/c${ID}.key"
    LAST_BYTE=$((ID + 100))
elif [[ "$ROLE" == "replica" || "$ROLE" == "faulty-replica" ]]; then
    PRIVATE_KEY_PATH="${CONFIG_PATH}/keys/r${ID}.key"
    LAST_BYTE=$((ID + 10))
else
    echo "Usage: $0 {client|replica|faulty-replica} <id>"
    exit 1
fi

IP="192.0.2.${LAST_BYTE}"

docker run --rm -it \
    --name "$NAME" \
    --network "$NETWORK" \
    --ip "${IP}" \
    modsmart-kv "$ROLE" "$ID" "$CONFIG_PATH" "$PRIVATE_KEY_PATH"
