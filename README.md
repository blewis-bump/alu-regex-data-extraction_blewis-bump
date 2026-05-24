# Regular expression Data Extraction.

## Assignment Overview

In this project i attempt to showcase my knowldege by practicing **regular expressions (regex)** and **text processing in Python**. The task required building a script that reads a raw unstructured text file and automatically extracts, validates, masks, and saves structured data from it.

The raw input file contains a mix of emails, URLs, phone numbers, credit card numbers, duplicate entries, malformed data, and intentional injection attacks — all in one plain text block.

---

## Goal

Extract meaningful, clean, and secure data from messy raw text by:

- Identifying and categorizing valid and invalid contact information
- Detecting and filtering suspicious/malicious inputs (XSS, SQL injection)
- Masking sensitive data (credit card numbers, email usernames) before display or storage
- Saving structured results to a JSON file for downstream use

---

## Project Structure

```
projects/
├── src/
│   └── main.py          # Core extraction script
├── input/
│   └── raw-text.txt     # Raw unstructured input data
├── output/
│   └── sample-output.json   # Structured JSON output (auto-generated)
└── README.md
```

---

## Tech Stack

| Tool / Library | Purpose |
|---|---|
| **Python 3** | Core language |
| **`re` module** | Regular expression matching, extraction, and substitution |
| **`json` module** | Serializing results to structured JSON |
| **`pathlib.Path`** | Cross-platform file path handling |

No external dependencies — runs on the Python standard library alone.

---

## How the Program Works

### 1. Input Reading
The script resolves the path to `input/raw-text.txt` relative to the script's own location using `pathlib`, then reads the entire file into memory as a UTF-8 string.

### 2. Regex Patterns Defined
Five core patterns are compiled:

- **`email_pattern`** — matches any standard email address (letters, digits, dots, `+`, `-`, `%`, `_` in the local part; domain must end with a 2+ letter TLD)
- **`alu_email_pattern`** — stricter variant that only matches the three known ALU domain variants (`alueducation.com`, `si.alueducation.com`, `alumni.alueducation.com`)
- **`url_pattern`** — matches `http://` and `https://` URLs, consuming everything up to the first whitespace (preserving query strings)
- **`phone_pattern`** — matches phone numbers with optional country code, optional parenthesized area code, and standard digit groupings (covers most international formats)
- **`credit_card_pattern`** — matches 16-digit card numbers optionally grouped in sets of 4 by spaces or dashes; word boundaries prevent partial matches

### 3. Extraction & Cleaning Pipeline
Each data type goes through a consistent pipeline:

```
extract_matches()  →  remove_duplicates()  →  remove_suspicious_data()
```

- **`extract_matches(pattern, text)`** — runs `re.findall()` over the full text
- **`remove_duplicates(items)`** — converts to a set and back to drop repeated values
- **`remove_suspicious_data(items)`** — drops any item containing `<script>` or `javascript:` injection vectors

### 4. Validation
- **`validate_phone_numbers()`** — strips non-digit characters, then checks that the remaining digit count falls between 7 and 15 (the E.164 standard range). Returns two lists: valid and invalid.
- **`find_invalid_emails()`** — uses a deliberately loose pattern (`\S+@\S+`) to catch anything email-shaped, then flags any candidate that did not pass the strict `email_pattern` as invalid.

### 5. Masking (Privacy Protection)
- **`mask_credit_card(card)`** — strips non-digit characters, then formats as `****-****-****-XXXX`, showing only the last 4 digits (PCI-DSS display guideline).
- **`mask_email(email)`** — keeps the first and last character of the username and replaces the rest with `******`, so `john.doe@example.com` becomes `j******e@example.com`.

### 6. Security Scan
**`detect_suspicious_input(text)`** scans the raw text for five known attack patterns using `re.IGNORECASE`:
- `<script>` — XSS script tag injection
- `javascript:` — XSS protocol handler injection
- `DROP TABLE` — SQL DDL injection
- `SELECT * FROM` — SQL data exfiltration attempt
- `--` — SQL comment truncation

Any matches are collected and included in the output under `suspicious_inputs`.

### 7. Output
Results are written to `output/sample-output.json` with `json.dump(..., indent=4)`. The console prints masked emails, URLs, phone numbers, masked credit cards, and a final extraction summary.

---

## How to Run

### Prerequisites
- Python 3.7 or higher installed
- No additional packages required

### Steps

1. Clone or download the repository so the folder structure is intact (`src/`, `input/`, `output/`).

2. Make sure `input/raw-text.txt` exists with your raw text data.

3. Open a terminal and navigate to the `src/` directory:

```bash
cd path/to/projects/src
```

4. Run the script:

```bash
python main.py
```

5. Check the console for the printed summary, and open `output/sample-output.json` for the full structured results.

### Expected Console Output (excerpt)

```
 Valid emails
s******t@alueducation.com
i******o@example.com
...

 extraction summary
Valid Emails: 6
Invalid Emails: 2
ALU Emails: 3
URLs: 3
Valid Phone Numbers: 4
Invalid Phone Numbers: 0
Credit Cards Found: 2

Extraction completed successfully.
JSON output saved to: .../output/sample-output.json
```

---

## Key Takeaways (What I Learned)

### Regular Expressions are Powerful but Precise
Writing regex patterns taught me that small mistakes — a missing `?`, a wrong character class, a missing word boundary `\b` — can completely change what gets matched. For example, without `\b` on the credit card pattern, a 20-digit string would produce false positives.

### The Difference Between Matching and Validating
I learned to distinguish between *finding candidates* (broad pattern) and *validating them* (strict pattern). The `find_invalid_emails` function deliberately uses a loose pattern to catch anything email-shaped, then compares against the strict standard — a two-pass approach that catches malformed entries the strict pattern would silently skip.

### Security Must Be Checked at the Input Boundary
The `detect_suspicious_input` and `remove_suspicious_data` functions showed me that input sanitization must happen before any processing, not after. Trusting raw text to be clean is how XSS and SQL injection attacks system

### Structured Output Enables Downstream Use
Writing results to JSON instead of just printing them means the data can be consumed by other scripts, dashboards, or APIs without re-parsing console output — a habit that scales to real production pipelines.
