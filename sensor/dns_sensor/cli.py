"""CLI entrypoint for the DNS sensor."""

import logging
import time

from dns_sensor.config import SensorSettings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("dns_sensor")


def main() -> None:
    """Run the DNS sensor in the configured mode."""
    settings = SensorSettings()
    logger.info(
        "Starting DNS sensor (mode=%s, api_url=%s, batch_size=%d, anonymize_ips=%s)",
        settings.mode,
        settings.api_url,
        settings.batch_size,
        settings.anonymize_ips,
    )
    # Phase 2 will implement live Scapy capture, PCAP replay, and traffic simulation.
    try:
        while True:
            time.sleep(30)
    except KeyboardInterrupt:
        logger.info("DNS sensor shutting down.")


if __name__ == "__main__":
    main()
