#!/bin/bash
set -eu
export LOG_DIR=/tmp/kafka-logs
/opt/kafka/bin/kafka-storage.sh format --ignore-formatted -t MkU3OEVBNTcwNTJENDM2Qg -c /config/kafka.properties
exec /opt/kafka/bin/kafka-server-start.sh /config/kafka.properties
