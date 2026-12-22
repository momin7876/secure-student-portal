#!/bin/bash
# Creates the topic and gives each service only the rights it needs.
set -eu
export LOG_DIR=/tmp/kafka-logs
cat > /tmp/client.properties <<'P'
security.protocol=SSL
ssl.keystore.type=PEM
ssl.keystore.location=/certs/kafka/keystore.pem
ssl.truststore.type=PEM
ssl.truststore.location=/certs/ca.crt
P
run() { tool=$1; shift; "/opt/kafka/bin/$tool" --bootstrap-server kafka:9092 --command-config /tmp/client.properties "$@"; }
run kafka-topics.sh --create --if-not-exists --topic security-events --partitions 1 --replication-factor 1
run kafka-acls.sh --add --allow-principal User:CN=portal --producer --topic security-events
run kafka-acls.sh --add --allow-principal User:CN=audit --consumer --topic security-events --group audit
run kafka-acls.sh --list
