# AI Red Team Course

A hands-on collection of tools and techniques for Azure and Office 365 security assessments. Each objective is a folder with its own toolset, built from real-world pentesting needs.

## Repository Structure

```
AI-RedTeam-Course/
├── README.md
├── LICENSE
├── objective-1/          ← Azure & O365 Recon Toolkit
│   ├── azure_web_enum.py
│   ├── o365_email_validator.py
│   ├── username_generator.py
│   └── requirements.txt
└── objective-2/          ← (coming soon)
```

---

# Objective 1: Azure & O365 Reconnaissance

A set of three Python tools that work together for Azure and Office 365 reconnaissance during **authorized** security assessments. Built from real-world pentesting needs — not theoretical, not over-engineered. Just tools that work.

> **Heads up**: These tools are for authorized security testing, red team engagements, CTF challenges, and educational purposes only. Always get written permission before scanning anything you don't own. Unauthorized use is illegal and unethical. Don't be that person.

---

## The Idea Behind This Toolkit

When you're doing recon against an Azure/O365 environment, you usually follow a pipeline:

1. **Find names** — from LinkedIn, company websites, public docs, whatever
2. **Turn names into email guesses** — because organizations use predictable patterns (`john.smith@company.com`, `jsmith@company.com`, etc.)
3. **Validate which emails actually exist** — without triggering login alerts
4. **Enumerate the web apps** — find leaked credentials, Azure resources, admin panels, API endpoints

That's exactly what these three tools do, in that order.

```
Names  ──>  username_generator.py  ──>  Emails
Emails ──>  o365_email_validator.py ──>  Valid Emails
Target ──>  azure_web_enum.py      ──>  Credentials, Azure Resources, Admin Panels, etc.
```

---

## Installation

You need **Python 3.7+** and the `requests` library. That's it.

```bash
git clone https://github.com/cyberguy-il/AI-RedTeam-Course.git
cd AI-RedTeam-Course/objective-1
pip install -r requirements.txt
```

The `requirements.txt` literally just has `requests`. Everything else is Python standard library.

If you prefer isolation:
```bash
python -m venv venv
source venv/bin/activate   # Linux/macOS
# or: venv\Scripts\activate  # Windows
pip install -r requirements.txt
```

---

## Tool 1: Username Generator

**`username_generator.py`** — Takes a first and last name (or a file of names) and generates every common username and email permutation you'd expect to see in a corporate environment.

### Why This Works

Organizations are predictable. If someone's name is John Smith and the company domain is `company.com`, their email is almost certainly one of: `john.smith@company.com`, `jsmith@company.com`, `john.s@company.com`, `smithj@company.com`, or one of about 40 other variations. This tool generates all of them so you don't have to guess which pattern the org uses — you just test them all.

### Usage

```bash
# Single name, generate emails for a domain
python username_generator.py -f John -l Smith -d company.onmicrosoft.com

# You can also pass a full email — it extracts the domain automatically
python username_generator.py -f John -l Smith -d noc@company.onmicrosoft.com

# From a file of names (one "firstname lastname" per line)
python username_generator.py --file names.txt -d company.com

# Just usernames, no domain
python username_generator.py -f John -l Smith --usernames-only

# Output everything (usernames + emails)
python username_generator.py -f John -l Smith -d company.com --all

# Custom output file
python username_generator.py -f John -l Smith -d company.com -o targets.txt
```

### What It Generates

For "John Smith" you get ~40 permutations including:
- `john`, `smith`, `johnsmith`, `john.smith`, `john_smith`, `john-smith`
- `jsmith`, `j.smith`, `johns`, `john.s`
- `smithjohn`, `smith.john`
- `JohnSmith`, `John.Smith`, `JOHNSMITH`
- `johnsmith1`, `john.smith1`, `johnsmith123`
- ... and more

With a domain, each becomes an email: `john.smith@company.com`, etc.

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `-f` / `--first` | — | First name |
| `-l` / `--last` | — | Last name |
| `-d` / `--domain` | — | Email domain (or full email — domain gets extracted) |
| `--file` | — | File with names (`firstname lastname` per line) |
| `-o` / `--output` | `output.txt` | Output file |
| `--all` | false | Output both usernames and emails |
| `--usernames-only` | false | Skip email generation |

---

## Tool 2: O365 Email Validator

**`o365_email_validator.py`** — Takes a list of email addresses and checks which ones are real Office 365 accounts. **No login attempts are made.** It just asks Microsoft "does this account exist?" and Microsoft answers.

### Why This Works

Microsoft exposes an endpoint at `https://login.microsoftonline.com/common/GetCredentialType` that's designed for the login page UI — when you type your email on the Microsoft login page, it uses this endpoint to determine what kind of authentication to show you (password, federated, etc.). A side effect is that it tells you whether the account exists:

- **`IfExistsResult = 0`** → The account exists (VALID)
- **`IfExistsResult = 1`** → No such account (INVALID)
- **Other values** → Throttled or ambiguous (UNKNOWN)

This isn't a vulnerability — it's by design. But it's incredibly useful for recon because you can validate hundreds of email guesses without ever attempting a login, which means:
- No failed login events in the target's logs
- No account lockouts
- No MFA triggers
- No Conditional Access alerts

**Important**: Microsoft does throttle this endpoint. If you hammer the same address repeatedly, you'll start getting false positives. Use reasonable delays and don't re-check addresses you've already validated.

### Usage

```bash
# Single email
python o365_email_validator.py -e john.smith@company.onmicrosoft.com

# From a file (one email per line)
python o365_email_validator.py -f emails.txt

# Save valid results to custom file
python o365_email_validator.py -f emails.txt -o valid_emails.txt

# Fast mode (20 threads)
python o365_email_validator.py -f emails.txt -t 20

# Slow and careful (avoid throttling)
python o365_email_validator.py -f emails.txt -t 5 --delay 1
```

### Chaining with the Username Generator

This is where the pipeline comes together:

```bash
# Step 1: Generate email permutations
python username_generator.py -f John -l Smith -d company.onmicrosoft.com -o candidates.txt

# Step 2: Validate which ones actually exist
python o365_email_validator.py -f candidates.txt -o valid_emails.txt
```

Now you have a list of confirmed O365 accounts. That's your target list for phishing simulations, password spraying (with authorization!), or further enumeration.

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `-e` / `--email` | — | Single email to check |
| `-f` / `--file` | — | File with emails (one per line) |
| `-o` / `--output` | `valid_emails.txt` | Where to save valid emails |
| `-t` / `--threads` | 10 | Parallel threads |
| `--delay` | 0.3 | Seconds between requests per thread |
| `--no-save` | false | Don't save to file |

### Sample Output

```
[*] Loaded 42 emails from candidates.txt
[*] Checking 42 email(s) against O365 with 10 threads...

  [1/42] john.smith@company.onmicrosoft.com - VALID +++
  [2/42] jsmith@company.onmicrosoft.com - INVALID
  [3/42] j.smith@company.onmicrosoft.com - VALID +++
  ...

==================================================
 Results: 5 valid, 35 invalid, 2 unknown
==================================================

[+] Valid emails:
    john.smith@company.onmicrosoft.com
    j.smith@company.onmicrosoft.com
    ...

[*] Valid emails saved to valid_emails.txt
```

---

## Tool 3: Azure Web App Enumerator

**`azure_web_enum.py`** — Crawls a web application and extracts everything useful: emails, credentials, Azure resource links, admin panels, API endpoints, server info, and more.

### Why This Works

Web applications leak information in ways developers don't always realize:

- **HTML comments** — developers leave TODO notes, internal URLs, even credentials in comments that get shipped to production
- **JavaScript files** — API keys, connection strings, and internal endpoints often end up hardcoded in client-side JS bundles
- **Hidden form fields** — anti-forgery tokens, internal IDs, and sometimes actual secrets
- **Azure resource names** — references to `*.blob.core.windows.net`, `*.database.windows.net`, `*.vault.azure.net` etc. reveal the backend infrastructure
- **Server headers** — `X-Powered-By`, `Server`, `X-AspNet-Version` tell you exactly what's running
- **Admin paths** — `/admin`, `/swagger`, `/graphql`, `/.env`, `/.git/config` are often left exposed

This tool automates the boring part of checking all of this. It crawls the site (staying within the domain), grabs every page, analyzes the HTML and JS, probes common admin paths, and gives you a structured report.

### Usage

```bash
# Basic scan
python azure_web_enum.py https://target.azurewebsites.net

# Save results to JSON
python azure_web_enum.py https://target.azurewebsites.net -o results.json

# Deep crawl
python azure_web_enum.py https://target.azurewebsites.net --depth 5 --max-pages 200

# Quick surface scan
python azure_web_enum.py https://target.azurewebsites.net --depth 1 --max-pages 20

# Skip admin path scanning
python azure_web_enum.py https://target.azurewebsites.net --no-admin

# Slow and polite (for rate-limited targets)
python azure_web_enum.py https://target.azurewebsites.net --delay 2.0

# Custom User-Agent
python azure_web_enum.py https://target.azurewebsites.net --user-agent "SecurityAudit/1.0"
```

### What It Finds

| Category | What | How |
|----------|------|-----|
| **Emails** | Email addresses in HTML, JS, comments | Regex extraction across all page content |
| **Azure Resources** | 17+ Azure service domains (Blob Storage, SQL DB, Key Vault, etc.) | Pattern matching for `*.azurewebsites.net`, `*.blob.core.windows.net`, etc. |
| **Credentials** | Passwords, API keys, tokens, connection strings, JWTs | Regex patterns for common credential formats |
| **Admin Panels** | 35+ common admin/sensitive paths | HTTP probing with status code analysis |
| **Login Forms** | Pages with password fields | HTML form analysis |
| **API Endpoints** | `/api/*` paths referenced in code | JS and HTML extraction |
| **HTML Comments** | Developer comments that might contain secrets | HTML parser comment extraction |
| **Hidden Fields** | Hidden form inputs with values | HTML form analysis |
| **Server Info** | Technology stack from response headers | HTTP header inspection |

### The 5-Phase Process

1. **Crawl** — BFS crawl staying within the target domain, up to `--depth` levels and `--max-pages` pages
2. **Analyze HTML** — Parse every page for forms, comments, hidden fields, meta tags, emails, creds, Azure resources
3. **Analyze JavaScript** — Fetch and scan all external JS files + inline scripts
4. **Admin Scan** — Probe 35+ common admin/sensitive paths
5. **Header Analysis** — Extract server technology info from HTTP headers

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `url` | (required) | Target URL |
| `--depth` | 3 | Max crawl depth |
| `--max-pages` | 100 | Max pages to crawl |
| `--delay` | 0.5 | Seconds between requests |
| `--timeout` | 10 | Request timeout in seconds |
| `--no-admin` | false | Skip admin panel scanning |
| `-o` / `--output` | — | Save results to JSON |
| `--user-agent` | Chrome UA | Custom User-Agent |

### Azure Resources It Detects

The tool looks for references to these Azure service domains:

| Pattern | Service |
|---------|---------|
| `*.azurewebsites.net` | App Service / Web Apps |
| `*.blob.core.windows.net` | Blob Storage |
| `*.database.windows.net` | Azure SQL Database |
| `*.vault.azure.net` | Key Vault |
| `*.azurecr.io` | Container Registry |
| `*.servicebus.windows.net` | Service Bus |
| `*.table.core.windows.net` | Table Storage |
| `*.queue.core.windows.net` | Queue Storage |
| `*.file.core.windows.net` | File Storage |
| `*.azurefd.net` | Azure Front Door |
| `*.trafficmanager.net` | Traffic Manager |
| `*.cloudapp.azure.com` | Cloud Services |
| `*.azure-api.net` | API Management |
| `*.azurecontainer.io` | Container Instances |
| `*.cognitiveservices.azure.com` | Cognitive Services |
| `*.search.windows.net` | Azure Search |
| `*.redis.cache.windows.net` | Redis Cache |
| `*.documents.azure.com` | Cosmos DB |

---

## Full Pipeline Example

Here's the complete workflow from start to finish:

```bash
# 1. You found some names on LinkedIn for TargetCorp
cat > names.txt << EOF
John Smith
Jane Doe
Mike Johnson
Sarah Williams
EOF

# 2. Generate all email permutations
python username_generator.py --file names.txt -d targetcorp.onmicrosoft.com -o candidates.txt

# 3. Find which emails are real O365 accounts
python o365_email_validator.py -f candidates.txt -o valid_accounts.txt

# 4. Enumerate their web application
python azure_web_enum.py https://targetcorp.azurewebsites.net -o webapp_findings.json

# Now you have:
# - valid_accounts.txt    → confirmed O365 accounts
# - webapp_findings.json  → leaked creds, Azure resources, admin panels, etc.
```

---

## Tips From Experience

- **Start shallow**: Use `--depth 1` on large sites first. You'll be surprised how much you find on just the surface.
- **Watch the throttling**: The O365 validator works great, but Microsoft will start returning garbage if you go too fast. Use `--delay 1` for large lists.
- **Check the JSON**: The console output truncates long values. The JSON file (`-o`) has everything.
- **Chain your findings**: Found a `*.blob.core.windows.net` URL? Check if it allows anonymous access. Found an email? Feed it back into the validator with different domain variations.
- **Don't skip `--no-admin`**: The admin path scan is noisy (35+ requests) but it's where you find Swagger docs, exposed `.env` files, and open admin panels.
- **JS files are gold**: The web enumerator's JS analysis phase is where most credential leaks come from. Developers hardcode API keys in frontend bundles all the time.

---

## Contributing

Found a bug? Want to add more patterns? PRs welcome.

Some ideas for contributions:
- More Azure resource patterns (new services get added regularly)
- Additional admin path wordlists
- Output format options (CSV, HTML report)
- Integration with other tools (like feeding results into BloodHound or ROADtools)
- Rate limiting detection and auto-throttle

---

## Credits

- **O365 Email Validator** is based on the original [o365creeper](https://github.com/LMGsec/o365creeper) concept by Korey McKinley (LMG Security), rewritten for Python 3 with threading and improvements.
- Built during the [Altered Security](https://www.yoursite.com) DVAA / DVCA Azure security courses.

---

## License

MIT License — see [LICENSE](LICENSE) for details. Use responsibly.

---

## Disclaimer

This toolkit is provided for **authorized security testing and educational purposes only**. The authors are not responsible for any misuse or damage caused by this tool. Always ensure you have explicit written authorization before testing any systems you don't own. Unauthorized access to computer systems is illegal in most jurisdictions.
