"""Entrypoint for the modernized UPI Bank Server and live ledger dashboard."""

from upi_sim.http_server import main

if __name__ == "__main__":
    raise SystemExit(main())
