#!/usr/bin/env python3
"""
Username & Email Permutation Generator
Generates all common username/email combinations from first + last names.
Used for user enumeration during authorized security assessments.
"""

import argparse
import sys


def generate_permutations(first, last):
    """Generate all username permutations from a first and last name."""
    f = first.lower()
    l = last.lower()
    fi = f[0]  # first initial
    li = l[0]  # last initial

    patterns = [
        # First name only
        f,                          # john
        f.capitalize(),             # John
        f.upper(),                  # JOHN

        # Last name only
        l,                          # smith
        l.capitalize(),             # Smith
        l.upper(),                  # SMITH

        # First + Last (no separator)
        f"{f}{l}",                  # johnsmith
        f"{f.capitalize()}{l.capitalize()}",  # JohnSmith
        f"{f.upper()}{l.upper()}",  # JOHNSMITH
        f"{l}{f}",                  # smithjohn
        f"{l.capitalize()}{f.capitalize()}",  # SmithJohn

        # First + Last (dot separator)
        f"{f}.{l}",                 # john.smith
        f"{f.capitalize()}.{l.capitalize()}",  # John.Smith
        f"{l}.{f}",                 # smith.john
        f"{l.capitalize()}.{f.capitalize()}",  # Smith.John

        # First + Last (underscore separator)
        f"{f}_{l}",                 # john_smith
        f"{f.capitalize()}_{l.capitalize()}",  # John_Smith
        f"{l}_{f}",                 # smith_john

        # First + Last (dash separator)
        f"{f}-{l}",                 # john-smith
        f"{f.capitalize()}-{l.capitalize()}",  # John-Smith
        f"{l}-{f}",                 # smith-john

        # First initial + Last
        f"{fi}{l}",                 # jsmith
        f"{fi}.{l}",               # j.smith
        f"{fi.upper()}{l.capitalize()}",  # JSmith
        f"{fi.upper()}.{l.capitalize()}",  # J.Smith
        f"{fi}_{l}",               # j_smith
        f"{fi}-{l}",               # j-smith

        # First + Last initial
        f"{f}{li}",                 # johns
        f"{f}.{li}",               # john.s
        f"{f.capitalize()}{li.upper()}",  # JohnS
        f"{f.capitalize()}.{li.upper()}",  # John.S
        f"{f}_{li}",               # john_s
        f"{f}-{li}",               # john-s

        # Both initials
        f"{fi}{li}",               # js
        f"{fi}.{li}",             # j.s

        # First initial + Last initial + Last
        f"{fi}{li}{l}",            # jssmith (rare but seen)

        # Numbers appended (common patterns)
        f"{f}{l}1",                # johnsmith1
        f"{f}.{l}1",              # john.smith1
        f"{f}{l}123",              # johnsmith123
    ]

    return list(dict.fromkeys(patterns))


def generate_emails(usernames, domain):
    """Append @domain to each username."""
    return [f"{u}@{domain}" for u in usernames]


def load_names_from_file(filepath):
    """Load names from file. Format: firstname lastname (one per line)."""
    names = []
    with open(filepath, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                names.append((parts[0], parts[1]))
            elif len(parts) == 1:
                names.append((parts[0], ""))
    return names


def main():
    parser = argparse.ArgumentParser(
        description="Generate username/email permutations from names",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Single name (saves to output.txt by default)
  python username_generator.py -f John -l Smith

  # Pass domain directly
  python username_generator.py -f John -l Smith -d projectfrontier.onmicrosoft.com

  # OR pass a full email — domain extracted automatically
  python username_generator.py -f John -l Smith -d noc@projectfrontier.onmicrosoft.com

  # From a names file
  python username_generator.py --file names.txt -d company.com

  # Custom output file
  python username_generator.py -f John -l Smith -d company.com -o users.txt

  # Emails + usernames (default is emails only)
  python username_generator.py -f John -l Smith -d company.com --all

Names file format (one per line):
  John Smith
  Jane Doe
  # lines starting with # are ignored
        """,
    )

    parser.add_argument("-f", "--first", help="First name")
    parser.add_argument("-l", "--last", help="Last name")
    parser.add_argument(
        "-d", "--domain",
        help="Email domain — pass the domain directly (e.g., projectfrontier.onmicrosoft.com) "
             "OR a full email (e.g., noc@projectfrontier.onmicrosoft.com) and the domain "
             "will be extracted automatically",
    )
    parser.add_argument("--file", help="File with names (firstname lastname per line)")
    parser.add_argument(
        "-o", "--output", default="output.txt",
        help="Save output to file (default: output.txt)",
    )
    parser.add_argument("--all", action="store_true", help="Output usernames AND emails (default: emails only)")
    parser.add_argument("--usernames-only", action="store_true", help="Output only usernames (no emails)")

    args = parser.parse_args()

    if not args.first and not args.file:
        parser.print_help()
        print("\nError: provide -f/-l or --file")
        sys.exit(1)

    # Extract domain from email if user passed full email (e.g., noc@projectfrontier.onmicrosoft.com)
    if args.domain and "@" in args.domain:
        full_email = args.domain
        args.domain = full_email.split("@", 1)[1]
        print(f"[*] Extracted domain from email: {args.domain}")

    # Collect all name pairs
    name_pairs = []
    if args.file:
        name_pairs = load_names_from_file(args.file)
        print(f"[*] Loaded {len(name_pairs)} names from {args.file}")
    if args.first:
        last = args.last or ""
        name_pairs.append((args.first, last))

    all_output = []

    for first, last in name_pairs:
        if not last:
            usernames = [
                first.lower(),
                first.capitalize(),
                first.upper(),
            ]
        else:
            usernames = generate_permutations(first, last)

        header = f"\n--- {first} {last} ({len(usernames)} permutations) ---"
        print(header)

        if args.domain and not args.usernames_only:
            emails = generate_emails(usernames, args.domain)
            if args.all:
                lines = usernames + [""] + emails
                save_lines = usernames + emails
            else:
                lines = emails
                save_lines = emails
        else:
            lines = usernames
            save_lines = usernames

        for line in lines:
            print(f"  {line}")

        all_output.extend(save_lines)

    # Deduplicate
    seen = set()
    deduped = []
    for item in all_output:
        if item and item not in seen:
            seen.add(item)
            deduped.append(item)

    print(f"\n[*] Total unique entries: {len(deduped)}")

    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("\n".join(deduped) + "\n")
    print(f"[*] Saved to {args.output}")


if __name__ == "__main__":
    main()
