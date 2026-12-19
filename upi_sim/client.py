"""Interactive CLI user client for the modernized UPI simulation bank.

Key security improvements over v1:
- PIN is entered via ``getpass`` (never echoed in terminal).
- Payments are authorized directly with the Bank Server (never sent through merchant POS).
- QR URIs follow ``upi://pay?...`` and signatures are verified before paying.
- Every transaction attaches a fresh nonce, UTC timestamp, and idempotency key.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import urllib.error
import urllib.request
from typing import Any

from .security import generate_nonce, generate_token, utc_now_iso


def _request_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[dict[str, Any], int]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8")), resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return json.loads(raw), exc.code
        except json.JSONDecodeError:
            return {"status": "error", "message": raw or str(exc)}, exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"status": "error", "message": str(exc)}, 0


def _print_json(resp: dict[str, Any], status: int) -> None:
    print(f"[HTTP {status}] {json.dumps(resp, indent=2, ensure_ascii=False)}")


def register_user(bank_url: str) -> str | None:
    print("\n=== Register User ===")
    name = input("Full Name: ").strip()
    mobile = input("Mobile (10 digits): ").strip()
    handle = input("Preferred VPA handle (blank to auto-generate): ").strip() or None
    pin = getpass.getpass("Set 4 or 6 digit UPI PIN: ").strip()
    balance = input("Opening Balance (INR, e.g. 5000.00): ").strip() or "0.00"

    resp, status = _request_json(
        f"{bank_url}/api/register/user",
        method="POST",
        payload={
            "name": name,
            "mobile": mobile,
            "handle": handle,
            "pin": pin,
            "balance": balance,
        },
    )
    _print_json(resp, status)
    if status == 201 and resp.get("status") == "success":
        return str(resp["vpa"])
    return None


def pay_via_qr(bank_url: str, default_vpa: str | None) -> None:
    print("\n=== Pay via Signed UPI QR ===")
    upi_uri = input("Paste upi://pay?... URI: ").strip()
    verify_resp, verify_status = _request_json(
        f"{bank_url}/api/qr/verify",
        method="POST",
        payload={"upi_uri": upi_uri},
    )
    if verify_status != 200 or not verify_resp.get("signature_valid"):
        print("\n[BLOCKED] QR verification failed:")
        _print_json(verify_resp, verify_status)
        return

    print(
        f"Verified Payee: {verify_resp['payee_name']} ({verify_resp['payee_vpa']}) "
        f"| Exists: {verify_resp['payee_exists']}"
    )
    if verify_resp.get("amount"):
        amount = str(verify_resp["amount"])
        print(f"Dynamic QR locked amount: ₹{amount}")
    else:
        amount = input("Amount to pay (INR): ").strip()

    payer_vpa = input(f"Your VPA [{default_vpa or ''}]: ").strip() or (default_vpa or "")
    pin = getpass.getpass("Enter UPI PIN (sent directly to Bank, hidden): ").strip()
    note = input("Note (optional): ").strip()

    resp, status = _request_json(
        f"{bank_url}/api/transactions",
        method="POST",
        payload={
            "payer_vpa": payer_vpa,
            "upi_uri": upi_uri,
            "amount": amount,
            "pin": pin,
            "note": note,
            "nonce": generate_nonce(),
            "idempotency_key": f"cli-{generate_token(12)}",
            "timestamp": utc_now_iso(),
        },
    )
    _print_json(resp, status)


def pay_p2p(bank_url: str, default_vpa: str | None) -> None:
    print("\n=== Direct VPA Transfer (P2P / Merchant) ===")
    payer_vpa = input(f"Your VPA [{default_vpa or ''}]: ").strip() or (default_vpa or "")
    payee_vpa = input("Recipient VPA (e.g. merchant@upi): ").strip()
    amount = input("Amount (INR): ").strip()
    note = input("Note (optional): ").strip()
    pin = getpass.getpass("Enter UPI PIN (hidden): ").strip()

    resp, status = _request_json(
        f"{bank_url}/api/transactions",
        method="POST",
        payload={
            "payer_vpa": payer_vpa,
            "payee_vpa": payee_vpa,
            "amount": amount,
            "pin": pin,
            "note": note,
            "nonce": generate_nonce(),
            "idempotency_key": f"p2p-{generate_token(12)}",
            "timestamp": utc_now_iso(),
        },
    )
    _print_json(resp, status)


def check_balance(bank_url: str, default_vpa: str | None) -> None:
    print("\n=== Check Balance ===")
    vpa = input(f"VPA [{default_vpa or ''}]: ").strip() or (default_vpa or "")
    pin = getpass.getpass("PIN (or merchant password): ").strip()
    resp, status = _request_json(
        f"{bank_url}/api/accounts/balance",
        method="POST",
        payload={"vpa": vpa, "pin": pin},
    )
    _print_json(resp, status)


def view_statement(bank_url: str, default_vpa: str | None) -> None:
    print("\n=== Account Statement ===")
    vpa = input(f"VPA [{default_vpa or ''}]: ").strip() or (default_vpa or "")
    pin = getpass.getpass("PIN (or merchant password): ").strip()
    resp, status = _request_json(
        f"{bank_url}/api/accounts/statement",
        method="POST",
        payload={"vpa": vpa, "pin": pin, "limit": 20},
    )
    _print_json(resp, status)


def verify_ledger(bank_url: str) -> None:
    resp, status = _request_json(f"{bank_url}/api/ledger/verify", method="POST", payload={})
    _print_json(resp, status)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Interactive UPI User Client")
    parser.add_argument("--bank-url", default="http://127.0.0.1:5000", help="Bank server URL")
    args = parser.parse_args(argv)
    bank_url = args.bank_url.rstrip("/")
    current_vpa: str | None = None

    print(f"Connected target: {bank_url} (dashboard: {bank_url}/)")
    while True:
        print("\n=== UPI USER MENU ===")
        print("1. Register User")
        print("2. Pay via Signed UPI QR (upi://pay?...)")
        print("3. Direct Transfer by VPA (P2P)")
        print("4. Check Balance")
        print("5. View Account Statement")
        print("6. Verify Ledger & Reconciliation Integrity")
        print("7. Exit")
        choice = input("Choose: ").strip()

        if choice == "1":
            vpa = register_user(bank_url)
            if vpa:
                current_vpa = vpa
        elif choice == "2":
            pay_via_qr(bank_url, current_vpa)
        elif choice == "3":
            pay_p2p(bank_url, current_vpa)
        elif choice == "4":
            check_balance(bank_url, current_vpa)
        elif choice == "5":
            view_statement(bank_url, current_vpa)
        elif choice == "6":
            verify_ledger(bank_url)
        elif choice == "7":
            break
        else:
            print("Invalid choice.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
