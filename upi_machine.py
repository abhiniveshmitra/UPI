"""Entrypoint for the Merchant UPI POS and HMAC-verified webhook listener."""

from upi_sim.merchant_pos import main

if __name__ == "__main__":
    raise SystemExit(main())
