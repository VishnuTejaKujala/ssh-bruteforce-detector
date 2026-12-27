# ssh-bruteforce-detector

Detects SSH brute-force bursts (sliding window), username spraying, and successful logins from an IP after an attack, from standard `auth.log` lines.

    python detector.py sample_auth.log --threshold 5 --window 60
    python -m unittest -v

Exit code is 1 when alerts are found, so it can run in CI or cron. Output is JSON for SIEM ingestion.
Limitations: IPv4 only, OpenSSH log format, no GeoIP or allow-lists yet.
