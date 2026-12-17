#!/usr/bin/env python3
"""
Office 365 Email Validator
Based on o365creeper by Korey McKinley (LMG Security).
Rewritten for Python 3+ with improvements.

Queries Microsoft Office 365 GetCredentialType endpoint to determine
if an email account is valid. Does not submit login attempts.

Note: Microsoft throttles this endpoint. Rapid repeated checks on the
same address may produce false positives. Best used with a list of
addresses gathered via OSINT.
"""

import argparse
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

URL = "https://login.microsoftonline.com/common/GetCredentialType"

HEADERS = {
    "Content-Type": "application/json",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
}


def check_email(session, email):
    """Check if an email exists in O365. Returns 'VALID', 'INVALID', or 'UNKNOWN'."""
    body = json.dumps({"Username": email})
    try:
        resp = session.post(URL, data=body, headers=HEADERS, timeout=10)
        data = resp.json()
        result = data.get("IfExistsResult", -1)
        # 0 = valid, 1 = invalid, 5/6 = other states
        if result == 0:
            return "VALID"
        elif result == 1:
            return "INVALID"
        else:
            return f"UNKNOWN (IfExistsResult={result})"
    except requests.RequestException as e:
        return f"ERROR ({e})"
    except (json.JSONDecodeError, KeyError):
        return "ERROR (bad response)"


def main():
    parser = argparse.ArgumentParser(
        description="Validate O365 email addresses without login attempts",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Single email
  python o365_email_validator.py -e user@company.onmicrosoft.com

  # From file (one email per line)
  python o365_email_validator.py -f emails.txt

  # Save valid results
  python o365_email_validator.py -f emails.txt -o valid_emails.txt

  # Fast with 20 threads
  python o365_email_validator.py -f emails.txt -t 20

  # Slower but safer (avoid throttling)
  python o365_email_validator.py -f emails.txt -t 5 --delay 1
        """,
    )
    parser.add_argument("-e", "--email", help="Single email address to validate")
    parser.add_argument("-f", "--file", help="File with email addresses (one per line)")
    parser.add_argument("-o", "--output", default="valid_emails.txt", help="Output file for valid emails (default: valid_emails.txt)")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of parallel threads (default: 10)")
    parser.add_argument("--delay", type=float, default=0.3, help="Delay between requests per thread (default: 0.3)")
    parser.add_argument("--no-save", action="store_true", help="Don't save results to file")

    args = parser.parse_args()

    if not args.email and not args.file:
        parser.print_help()
        print("\nError: provide -e or -f")
        sys.exit(1)

    session = requests.Session()
    valid_emails = []
    invalid_emails = []
    unknown_emails = []
    lock = threading.Lock()
    counter = [0]

    emails = []
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    emails.append(line)
        print(f"[*] Loaded {len(emails)} emails from {args.file}")
    if args.email:
        emails.append(args.email)

    total = len(emails)
    print(f"[*] Checking {total} email(s) against O365 with {args.threads} threads...\n")

    def check_one(email):
        if args.delay > 0:
            time.sleep(args.delay)
        result = check_email(session, email)
        with lock:
            counter[0] += 1
            n = counter[0]
            if result == "VALID":
                print(f"  [{n}/{total}] {email} - VALID +++")
                valid_emails.append(email)
            elif result == "INVALID":
                print(f"  [{n}/{total}] {email} - INVALID")
                invalid_emails.append(email)
            else:
                print(f"  [{n}/{total}] {email} - {result}")
                unknown_emails.append(email)
        return result

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {pool.submit(check_one, email): email for email in emails}
        for future in as_completed(futures):
            future.result()

    # Summary
    print(f"\n{'='*50}")
    print(f" Results: {len(valid_emails)} valid, {len(invalid_emails)} invalid, {len(unknown_emails)} unknown")
    print(f"{'='*50}")

    if valid_emails:
        print(f"\n[+] Valid emails:")
        for email in valid_emails:
            print(f"    {email}")

    # Save
    if valid_emails and not args.no_save:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write("\n".join(valid_emails) + "\n")
        print(f"\n[*] Valid emails saved to {args.output}")


if __name__ == "__main__":
    main()
