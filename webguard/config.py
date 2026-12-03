from dataclasses import dataclass


@dataclass(frozen=True)
class ScanConfig:
    # HTTP crawling limits
    max_pages: int = 30
    max_requests: int = 150
    max_bytes: int = 2_000_000

    # Network behavior
    delay: float = 0.5
    timeout: int = 10

    # Nuclei execution limits
    nuclei_general_enabled: bool = False
    nuclei_rate_limit: int = 5
    nuclei_concurrency: int = 5
    nuclei_timeout: int = 5
    nuclei_retries: int = 0
    nuclei_process_timeout: int = 180
    nuclei_tags: tuple = ("misconfig", "exposure", "cve", "sqli", "xss")
    nuclei_severities: tuple = (
        "low",
        "medium",
        "high",
        "critical",
    )

    # Global execution limit
    max_scan_seconds: int = 900

    def __post_init__(self):
        if not 1 <= self.max_pages <= 500:
            raise ValueError("max_pages must be between 1 and 500")

        if not 1 <= self.max_requests <= 1000:
            raise ValueError("max_requests must be between 1 and 1000")

        if not 1024 <= self.max_bytes <= 10_000_000:
            raise ValueError("max_bytes must be between 1024 and 10000000")

        if self.delay < 0:
            raise ValueError("delay cannot be negative")

        if not 1 <= self.timeout <= 60:
            raise ValueError("timeout must be between 1 and 60")

        if not 1 <= self.nuclei_rate_limit <= 20:
            raise ValueError("nuclei_rate_limit must be between 1 and 20")

        if not 1 <= self.nuclei_concurrency <= 10:
            raise ValueError("nuclei_concurrency must be between 1 and 10")

        if not 1 <= self.nuclei_timeout <= 30:
            raise ValueError("nuclei_timeout must be between 1 and 30")

        if not 0 <= self.nuclei_retries <= 1:
            raise ValueError("nuclei_retries must be 0 or 1")
        if not 30 <= self.nuclei_process_timeout <= 900:
            raise ValueError("nuclei_process_timeout must be between 30 and 900")

        if not 30 <= self.max_scan_seconds <= 1800:
            raise ValueError("max_scan_seconds must be between 30 and 1800")

        if not self.nuclei_tags:
            raise ValueError("At least one Nuclei tag is required")

        if not self.nuclei_severities:
            raise ValueError("At least one Nuclei severity is required")
