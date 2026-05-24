import re
import json
from pathlib import Path


#  file passing(Paths).

BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "input" / "raw-text.txt"
OUTPUT_FILE = BASE_DIR / "output" / "sample-output.json"

#Reading input file(raw_file)

text = INPUT_FILE.read_text(encoding="utf-8")

# Regural expression conditions(patterns).

# matches standard email addresses: local part allows letters, digits, dots, underscores, percent, plus, hyphen;
# domain must have at least one dot followed by a tld of 2 or more lowercase letters
email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}'

# restricts matches to only the three known alu domain variants using a non-capturing group with alternation
alu_email_pattern = (
    r'[a-zA-Z0-9._%+-]+@'
    r'(?:alueducation\.com|'
    r'si\.alueducation\.com|'
    r'alumni\.alueducation\.com)'
)

# matches http and https urls greedily up to the first whitespace keeps full url including query strings
url_pattern = r'https?://[^\s]+'

# matches phone numbers with optional country code (1-3 digits), optional area code in parens or plain digits,
# and two groups of digits separated by optional dashes or spaces (covers most international formats)
phone_pattern = (
    r'(?:\+\d{1,3}[\s-]?)?'
    r'(?:\(\d{3}\)|\d{3})'
    r'[-\s]?\d{3}'
    r'[-\s]?\d{4}'
)

# matches 16-digit credit card numbers optionally grouped by spaces or dashes in sets of 4;
# word boundaries prevent partial matches inside longer digit strings
credit_card_pattern = r'\b(?:\d{4}[- ]?){3}\d{4}\b'

# validation methods.

# uses re.findall to return all non-overlapping matches of the pattern across the full text
def extract_matches(pattern, text):
    return re.findall(pattern, text)

# converts the list to a set to drop duplicates, then back to a list to keep a consistent return type
def remove_duplicates(items):
    return list(set(items))

# security filter: drops any item containing known xss vectors before storing or displaying it
def remove_suspicious_data(items):
    safe_items = []

    for item in items:
        lower = item.lower()

        # blocks xss script tag injection attempts
        if "<script>" in lower:
            continue

        # blocks javascript: protocol injection (e.g. in href or event handlers)
        if "javascript:" in lower:
            continue

        safe_items.append(item)

    return safe_items

# masking: strips all non-digit characters first, then replaces the first 12 digits with asterisk groups
# so only the last 4 digits are visible — follows pci-dss display guidelines
def mask_credit_card(card):
    digits = re.sub(r"\D", "", card)
    return "****-****-****-" + digits[-4:]

# validates that digit-only length falls within the e.164 standard range (7–15 digits);
# anything shorter is a partial number, anything longer is not a real phone number
def validate_phone_numbers(phone_list):
    valid = []
    invalid = []

    for phone in phone_list:
        # strip all non-digit characters before counting so formatting differences don't affect the check
        digits = re.sub(r"\D", "", phone)

        if 7 <= len(digits) <= 15:
            valid.append(phone)
        else:
            invalid.append(phone)

    return valid, invalid

# catches malformed emails that the strict email_pattern rejects;
# \S+@\S+ is intentionally loose to catch anything email-shaped in the text
def find_invalid_emails(text, valid_emails):
    # broad pattern: any non-whitespace sequence containing @ — used only to find candidates, not to validate
    possible_email_pattern = r'\S+@\S+'

    all_possible = re.findall(possible_email_pattern, text)

    invalid = []

    for item in all_possible:
        # strip trailing punctuation that may have been captured as part of the match
        cleaned_item = item.strip(".,;:!?")

        # if a candidate did not pass the strict email_pattern it is considered invalid
        if cleaned_item not in valid_emails:
            invalid.append(cleaned_item)

    return list(set(invalid))

# privacy masking: keeps only the first and last character of the username and hides the rest with asterisks
# so the email is recognisable to its owner but not fully exposed in logs or output
def mask_email(email):
    parts = email.split("@")

    # guard: if there is no @ or more than one, return as-is rather than crashing
    if len(parts) != 2:
        return email

    username, domain = parts

    # very short usernames (1 char) cannot be meaningfully masked without losing all identity
    if len(username) < 2:
        return username + "@" + domain

    masked = (
        username[0]
        + "******"
        + username[-1]
    )

    return masked + "@" + domain

# security scan: searches the raw text for common injection and xss patterns before any further processing;
# re.IGNORECASE makes the check case-insensitive so mixed-case variants are also caught
def detect_suspicious_input(text):
    suspicious_patterns = [
        r'<script>',        # xss script tag
        r'javascript:',     # xss protocol handler
        r'DROP TABLE',      # sql ddl injection
        r'SELECT \* FROM',  # sql data exfiltration attempt
        r'--'               # sql comment used to truncate queries
    ]
    found = []

    for pattern in suspicious_patterns:
        matches = re.findall(pattern, text, re.IGNORECASE)
        found.extend(matches)
    return list(set(found))

# Extracting information from raw_file.
emails = extract_matches(email_pattern, text)
emails = remove_duplicates(emails)
emails = remove_suspicious_data(emails)

invalid_emails = find_invalid_emails(text, emails)

alu_emails = extract_matches(alu_email_pattern, text)
alu_emails = remove_duplicates(alu_emails)

urls = extract_matches(url_pattern, text)
urls = remove_duplicates(urls)

phones = extract_matches(phone_pattern, text)
phones = remove_duplicates(phones)

valid_phones, invalid_phones = validate_phone_numbers(phones)

cards = extract_matches(credit_card_pattern, text)

masked_cards = []

for card in cards:
    masked_cards.append(mask_credit_card(card))

suspicious_inputs = detect_suspicious_input(text)

#output format

results = {
    "emails": emails,
    "invalid_emails": invalid_emails,
    "alu_emails": alu_emails,
    "urls": urls,
    "phone_numbers": valid_phones,
    "invalid_phone_numbers": invalid_phones,
    "credit_cards": masked_cards,
    "suspicious_inputs": suspicious_inputs
}
#saving output into json file.
OUTPUT_FILE.parent.mkdir(exist_ok=True)

with open(OUTPUT_FILE, "w", encoding="utf-8") as output:
    json.dump(results, output, indent=4)

#Displayed list
print("\n Valid emails")
for email in emails:
    print(mask_email(email))

print("\n Invalid emails")
for email in invalid_emails:
    print(email)

print("\n urls")
for url in urls:
    print(url)

print("\n Phone numbers")
for phone in valid_phones:
    print(phone)

print("\n credit cards")
for card in masked_cards:
    print(card)

# overall summary
print("\n extraction summary")
#valid and invalid emails
print(f"Valid Emails: {len(emails)}")
print(f"Invalid Emails: {len(invalid_emails)}")
# alu emails.
print(f"ALU Emails: {len(alu_emails)}")
#urls
print(f"URLs: {len(urls)}")
# phone numbers
print(f"Valid Phone Numbers: {len(valid_phones)}")
print(f"Invalid Phone Numbers: {len(invalid_phones)}")
#credit card.
print(f"Credit Cards Found: {len(masked_cards)}")
# success message.
print("\nExtraction completed successfully.")
print(f"JSON output saved to: {OUTPUT_FILE}")
