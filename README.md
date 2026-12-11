# 🎣 Phishing URL Detector

🔗 **Live demo:** https://madhura-phishing-detector.streamlit.app/

![Demo](Screenshot.png)

A rule-based tool that scores URLs for phishing risk by analysing their structure, without ever visiting the link. Works from the command line or as a Streamlit app.

## What It Checks
- IP address used instead of a domain
- Missing HTTPS
- `@` symbol and extra `//` redirect tricks
- Excessive length, subdomains, hyphens or digits
- Punycode / lookalike domains
- URL shorteners and frequently abused TLDs
- Suspicious keywords (login, verify, bank, etc.)

Each check adds to a 0-100 risk score, which maps to **Likely Safe**, **Suspicious** or **Likely Phishing**.

## Tech Stack
`Python` `Streamlit`

## How to Run Locally
```bash
git clone https://github.com/madhurakhatale/phishing-url-detector.git
cd phishing-url-detector
pip install -r requirements.txt

streamlit run app.py                                              # web app
python detector.py "http://192.168.1.5/secure-login@bank.com"     # CLI
```

## Example
```
URL     : http://192.168.1.5/secure-login@bank.com
Verdict : Likely Phishing (risk 95/100)
 - Uses an IP address instead of a domain name
 - Does not use HTTPS
 - Contains '@' (can hide the real destination)
 - Suspicious keywords: login, secure, bank
 - Many digits in domain name
```

## Project Structure
```
phishing-url-detector/
├── app.py            # Streamlit web interface
├── detector.py       # Scoring logic + CLI
├── requirements.txt
└── README.md
```

## Future Improvements
- Train an ML classifier (Random Forest) on a labelled phishing dataset
- Add WHOIS domain-age and VirusTotal checks
- Browser extension

## Disclaimer
Heuristics can produce false positives and negatives. This is an educational project, not a replacement for security software.
