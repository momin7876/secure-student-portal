import os
import ssl

bind = "0.0.0.0:8443"  # nosec B104 - must listen inside the container
workers = 1            # one process keeps the metrics simple; threads give concurrency
threads = 8
certfile = os.environ["TLS_CERT_FILE"]
keyfile = os.environ["TLS_KEY_FILE"]
worker_tmp_dir = os.environ.get("WORKER_TMP_DIR", "/dev/shm")  # nosec B108
control_socket_disable = True


def ssl_context(_config, default_factory):
    context = default_factory()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def post_worker_init(_worker):
    # Metrics are on a separate port that is never published to users.
    from prometheus_client import start_http_server
    start_http_server(int(os.environ.get("METRICS_PORT", "9464")))
