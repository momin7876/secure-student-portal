"""Security events: printed as JSON (for Loki) and sent to Kafka (for audit)."""
import json
import logging
import sys
import uuid
from datetime import datetime, timezone

from confluent_kafka import KafkaException, Producer

log = logging.getLogger("security")
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter("%(message)s"))
log.addHandler(handler)
log.setLevel(logging.INFO)
log.propagate = False


class EventSender:
    def __init__(self, cfg):
        self.topic = cfg.kafka_topic
        self.producer = None
        if cfg.kafka_bootstrap:
            settings = {"bootstrap.servers": cfg.kafka_bootstrap, "client.id": "portal",
                        "message.timeout.ms": 10000, "enable.idempotence": True}
            if cfg.kafka_cert:
                settings.update({"security.protocol": "ssl", "ssl.ca.location": cfg.ca_file,
                                 "ssl.certificate.location": cfg.kafka_cert,
                                 "ssl.key.location": cfg.kafka_key})
            self.producer = Producer(settings)

    def send(self, event_type, username, source_ip, outcome, detail=""):
        event = {
            "id": str(uuid.uuid4()),
            "at": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "username": (username or "anonymous")[:64],
            "source_ip": source_ip or "unknown",
            "outcome": outcome,
            "detail": str(detail)[:200],
        }
        # json.dumps escapes new lines, so a user cannot forge extra log lines.
        log.info(json.dumps(event))
        if self.producer:
            try:
                self.producer.produce(self.topic, key=event["username"], value=json.dumps(event),
                                      callback=self._delivered)
                self.producer.poll(0)
            except (BufferError, KafkaException) as error:
                # The portal keeps working if Kafka is down; the log line remains.
                log.error(json.dumps({"event_type": "kafka_error", "detail": str(error)}))
        return event

    @staticmethod
    def _delivered(error, _message):
        if error:
            log.error(json.dumps({"event_type": "kafka_error", "detail": str(error)}))
