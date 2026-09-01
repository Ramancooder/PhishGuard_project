from flask import Flask, render_template, request
from urllib.parse import urlparse, unquote
import ipaddress
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


# ---------------------------------------------------------
# FLASK APPLICATION
# ---------------------------------------------------------

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


# ---------------------------------------------------------
# DATABASE CONFIGURATION
# ---------------------------------------------------------

# Store the SQLite database inside Flask's instance directory.
# This directory is ignored by Git using instance/ in .gitignore.
INSTANCE_DIR = Path(app.instance_path)
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)

DATABASE = INSTANCE_DIR / "phishguard.db"


# ---------------------------------------------------------
# SECURITY CONFIGURATION
# ---------------------------------------------------------

SUSPICIOUS_WORDS = {
    "account",
    "verify",
    "verification",
    "login",
    "signin",
    "sign-in",
    "password",
    "secure",
    "update",
    "confirm",
    "banking",
    "wallet",
    "suspended",
    "urgent",
    "payment",
    "gift",
    "prize",
    "recover",
}


SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
}


TRUSTED_BRANDS = {
    "google": ["google.com"],
    "microsoft": [
        "microsoft.com",
        "live.com",
        "outlook.com",
    ],
    "paypal": ["paypal.com"],
    "amazon": [
        "amazon.com",
        "amazon.in",
    ],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com"],
    "netflix": ["netflix.com"],
}


COMMON_PORTS = {80, 443}


# ---------------------------------------------------------
# DATABASE
# ---------------------------------------------------------

def get_db():
    """
    Create and return a SQLite database connection.
    Rows can be accessed using column names.
    """
    conn = sqlite3.connect(str(DATABASE))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """
    Create the scan_history table if it does not already exist.

    IMPORTANT:
    This function is called during application startup so that
    Gunicorn/Render also initializes the database.
    """
    conn = get_db()

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            input_url TEXT NOT NULL,
            normalized_url TEXT NOT NULL,
            hostname TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            finding_count INTEGER NOT NULL,
            scanned_at TEXT NOT NULL
        )
        """
    )

    conn.commit()
    conn.close()


def save_scan(report):
    """
    Save a successfully analyzed URL to the scan history.
    """
    conn = get_db()

    conn.execute(
        """
        INSERT INTO scan_history (
            input_url,
            normalized_url,
            hostname,
            risk_score,
            risk_level,
            finding_count,
            scanned_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report["input_url"],
            report["normalized_url"],
            report["hostname"],
            report["risk_score"],
            report["risk_level"],
            report["finding_count"],
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        ),
    )

    conn.commit()
    conn.close()


def get_history(limit=10):
    """
    Return the latest scan history records.
    """
    conn = get_db()

    rows = conn.execute(
        """
        SELECT
            id,
            input_url,
            normalized_url,
            hostname,
            risk_score,
            risk_level,
            finding_count,
            scanned_at
        FROM scan_history
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()

    conn.close()

    return rows


# ---------------------------------------------------------
# INITIALIZE DATABASE
# ---------------------------------------------------------

# IMPORTANT:
# This must NOT be placed only inside:
#
# if __name__ == "__main__":
#
# because Render uses Gunicorn, which imports this module
# instead of executing it as the main script.
init_db()


# ---------------------------------------------------------
# URL VALIDATION
# ---------------------------------------------------------

def validate_hostname(hostname):
    """
    Validate a normal DNS hostname.

    IP addresses are handled separately.

    Single-label hostnames such as 'google' or '787b'
    are rejected because PhishGuard is intended to analyze
    web URLs rather than local hostnames.
    """

    if not hostname:
        raise ValueError(
            "Could not find a valid hostname in that URL."
        )

    hostname = hostname.rstrip(".")

    # Maximum DNS hostname length
    if len(hostname) > 253:
        raise ValueError("The hostname is too long.")

    # Check whether this is an IP address
    try:
        ipaddress.ip_address(hostname)
        return
    except ValueError:
        pass

    # PhishGuard expects normal web domains.
    if "." not in hostname:
        raise ValueError(
            "Invalid URL. Enter a complete domain such as "
            "https://example.com."
        )

    labels = hostname.split(".")

    # Every label must contain something.
    if any(not label for label in labels):
        raise ValueError(
            "The hostname contains an empty domain label."
        )

    for label in labels:

        # Maximum label length
        if len(label) > 63:
            raise ValueError(
                "A hostname label is too long."
            )

        # DNS hostnames cannot contain underscores.
        if "_" in label:
            raise ValueError(
                "The hostname contains an invalid '_' character."
            )

        # Labels must begin with an alphanumeric character.
        if not re.match(r"^[A-Za-z0-9]", label):
            raise ValueError(
                "The hostname contains an invalid label."
            )

        # Labels must end with an alphanumeric character.
        if not re.search(r"[A-Za-z0-9]$", label):
            raise ValueError(
                "The hostname contains an invalid label."
            )

        # Only letters, digits and hyphens are allowed.
        if not re.match(r"^[A-Za-z0-9-]+$", label):
            raise ValueError(
                "The hostname contains invalid characters."
            )


def normalize_url(raw_url):
    """
    Normalize and strictly validate the submitted URL.

    A scheme is added when omitted, but the hostname must
    still be a valid web domain or IP address.
    """

    raw_url = raw_url.strip()

    if not raw_url:
        raise ValueError("Enter a URL to analyze.")

    # Reject spaces.
    if any(ch.isspace() for ch in raw_url):
        raise ValueError("The URL cannot contain spaces.")

    # Reject control characters.
    if any(ord(ch) < 32 for ch in raw_url):
        raise ValueError("The URL contains invalid characters.")

    # Add HTTP only when the user omitted a scheme.
    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        raw_url,
    ):
        raw_url = "http://" + raw_url

    try:
        parsed = urlparse(raw_url)
    except ValueError:
        raise ValueError("The URL could not be parsed.")

    # Only HTTP and HTTPS are supported.
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(
            "Only HTTP and HTTPS URLs are supported."
        )

    # Extract hostname safely.
    try:
        hostname = parsed.hostname
    except ValueError:
        raise ValueError(
            "The URL contains an invalid hostname."
        )

    if not hostname:
        raise ValueError(
            "Could not find a valid hostname in that URL."
        )

    hostname = hostname.rstrip(".").lower()

    # Validate hostname.
    validate_hostname(hostname)

    # Validate port.
    try:
        _ = parsed.port
    except ValueError:
        raise ValueError(
            "The URL contains an invalid port."
        )

    return raw_url, parsed


# ---------------------------------------------------------
# REGISTERED DOMAIN
# ---------------------------------------------------------

def get_registered_domain(hostname):
    """
    Best-effort registered-domain extraction without external
    dependencies.

    For production-grade public suffix handling, a package such
    as tldextract can be used.
    """

    host = hostname.rstrip(".").lower()

    # IP address
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    labels = [
        part for part in host.split(".")
        if part
    ]

    if len(labels) <= 2:
        return host

    common_two_level = {
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "net.au",
        "co.in",
        "firm.in",
        "net.in",
        "org.in",
        "com.br",
    }

    suffix2 = ".".join(labels[-2:])

    if suffix2 in common_two_level and len(labels) >= 3:
        return ".".join(labels[-3:])

    return ".".join(labels[-2:])


# ---------------------------------------------------------
# URL ANALYSIS
# ---------------------------------------------------------

def analyze_url(raw_url):

    normalized, parsed = normalize_url(raw_url)

    try:
        hostname = (
            parsed.hostname or ""
        ).rstrip(".").lower()
    except ValueError:
        raise ValueError(
            "The URL contains an invalid hostname."
        )

    registered_domain = get_registered_domain(hostname)

    path_and_query = unquote(
        (parsed.path or "") +
        " " +
        (parsed.query or "")
    ).lower()

    findings = []
    score = 0

    def flag(
        title,
        detail,
        points,
        severity="medium",
    ):
        nonlocal score

        findings.append(
            {
                "title": title,
                "detail": detail,
                "severity": severity,
            }
        )

        score += points

    # -----------------------------------------------------
    # IP ADDRESS
    # -----------------------------------------------------

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        flag(
            "IP address used as hostname",
            (
                "The hostname is an IP address rather than "
                "a conventional domain. This can be legitimate, "
                "but deserves review."
            ),
            20,
        )

    # -----------------------------------------------------
    # HTTP
    # -----------------------------------------------------

    if parsed.scheme.lower() == "http":
        flag(
            "HTTP scheme",
            (
                "The URL uses HTTP, which does not encrypt "
                "the connection. HTTPS alone would not prove "
                "a site is trustworthy."
            ),
            10,
            "low",
        )

    # -----------------------------------------------------
    # @ SYMBOL
    # -----------------------------------------------------

    if "@" in parsed.netloc:
        flag(
            "At-sign in authority",
            (
                "The URL contains user-info syntax that can "
                "make the actual hostname confusing. Check "
                "the parsed hostname carefully."
            ),
            20,
            "high",
        )

    if (
        parsed.username is not None
        or parsed.password is not None
    ):
        flag(
            "Embedded user information",
            (
                "User information appears before the @ "
                "separator in the URL authority."
            ),
            15,
            "high",
        )

    # -----------------------------------------------------
    # PUNYCODE
    # -----------------------------------------------------

    if (
        hostname.startswith("xn--")
        or ".xn--" in hostname
    ):
        flag(
            "Punycode hostname",
            (
                "The hostname includes an internationalized-domain "
                "encoding. This is not inherently malicious, "
                "but can warrant inspection."
            ),
            10,
        )

    # -----------------------------------------------------
    # LONG URL
    # -----------------------------------------------------

    if len(normalized) > 100:
        flag(
            "Long URL",
            f"The URL is {len(normalized)} characters long.",
            8,
            "low",
        )

    # -----------------------------------------------------
    # MANY SUBDOMAINS
    # -----------------------------------------------------

    if hostname.count(".") >= 3:
        flag(
            "Many subdomain levels",
            (
                f"The hostname contains {hostname.count('.')} "
                "dots. Deep subdomains can be legitimate; "
                "inspect the registered domain."
            ),
            8,
            "low",
        )

    # -----------------------------------------------------
    # HYPHEN
    # -----------------------------------------------------

    if "-" in hostname:
        flag(
            "Hyphen in hostname",
            (
                "Hyphens can appear in legitimate domains too; "
                "this is only a weak signal."
            ),
            4,
            "low",
        )

    # -----------------------------------------------------
    # DIGITS
    # -----------------------------------------------------

    if (
        any(ch.isdigit() for ch in hostname)
        and not is_ip
    ):
        flag(
            "Digits in hostname",
            (
                "The hostname includes digits. This is a weak "
                "indicator and is not evidence of phishing by itself."
            ),
            3,
            "low",
        )

    # -----------------------------------------------------
    # PORT
    # -----------------------------------------------------

    try:
        port = parsed.port
    except ValueError:
        port = None

    if (
        port is not None
        and port not in COMMON_PORTS
    ):
        flag(
            "Nonstandard port",
            (
                f"The URL specifies port {port}; verify "
                "that this is expected for the service."
            ),
            12,
        )

    # -----------------------------------------------------
    # URL SHORTENER
    # -----------------------------------------------------

    if registered_domain in SHORTENER_DOMAINS:
        flag(
            "URL shortener",
            (
                "The hostname matches a known URL-shortening "
                "service, so the final destination may be hidden."
            ),
            10,
        )

    # -----------------------------------------------------
    # SUSPICIOUS WORDS
    # -----------------------------------------------------

    matched_words = sorted(
        word
        for word in SUSPICIOUS_WORDS
        if re.search(
            rf"(?<![a-z0-9])"
            rf"{re.escape(word)}"
            rf"(?![a-z0-9])",
            hostname + " " + path_and_query,
        )
    )

    if matched_words:
        flag(
            "Potentially sensitive keywords",
            (
                "Found: "
                + ", ".join(matched_words)
                + ". These words are common on legitimate "
                "sites too."
            ),
            min(
                15,
                4 * len(matched_words),
            ),
            "low",
        )

    # -----------------------------------------------------
    # BRAND IMPERSONATION
    # -----------------------------------------------------

    brand_hits = []

    for brand, official_domains in TRUSTED_BRANDS.items():

        if brand in hostname and not any(
            registered_domain == domain
            or registered_domain.endswith(
                "." + domain
            )
            for domain in official_domains
        ):
            brand_hits.append(brand)

    if brand_hits:
        flag(
            "Possible brand impersonation",
            (
                "Brand name(s) in hostname: "
                + ", ".join(sorted(brand_hits))
                + ". The registered domain does not match "
                "the configured official domains."
            ),
            25,
            "high",
        )

    # -----------------------------------------------------
    # FINAL SCORE
    # -----------------------------------------------------

    score = min(score, 100)

    if score >= 50:

        level = "High"

        summary = (
            "Multiple risk indicators were found. "
            "Avoid visiting until independently verified."
        )

    elif score >= 25:

        level = "Medium"

        summary = (
            "Some risk indicators were found. "
            "Verify the domain and destination carefully."
        )

    elif score > 0:

        level = "Low"

        summary = (
            "A few weak indicators were found. "
            "This score is not proof of malicious activity."
        )

    else:

        level = "No obvious indicators"

        summary = (
            "These checks found no configured warning signs. "
            "This does not prove the URL is safe."
        )

    return {
        "input_url": raw_url,
        "normalized_url": normalized,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "scheme": parsed.scheme.lower(),
        "path": parsed.path or "/",
        "risk_score": score,
        "risk_level": level,
        "summary": summary,
        "findings": findings,
        "finding_count": len(findings),
    }


# ---------------------------------------------------------
# ROUTES
# ---------------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def index():

    report = None
    error = None
    url_value = ""

    if request.method == "POST":

        url_value = request.form.get(
            "url",
            "",
        )

        try:

            report = analyze_url(url_value)

            # Save only successfully analyzed URLs.
            save_scan(report)

        except ValueError as exc:

            error = str(exc)

        except sqlite3.Error as exc:

            # Database errors should not crash the whole page.
            error = (
                "The scan was completed, but the result "
                "could not be saved to scan history."
            )

            print(
                f"Database error while saving scan: {exc}"
            )

    # Always retrieve history after processing the request.
    try:

        history = get_history(10)

    except sqlite3.Error as exc:

        print(
            f"Database error while loading history: {exc}"
        )

        history = []

    return render_template(
        "index.html",
        report=report,
        error=error,
        url_value=url_value,
        history=history,
    )


@app.route("/health")
def health():

    return {
        "status": "ok",
        "application": "PhishGuard",
    }, 200


# ---------------------------------------------------------
# LOCAL DEVELOPMENT
# ---------------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
    )
