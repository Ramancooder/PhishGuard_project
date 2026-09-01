# 🛡️ PhishGuard — URL Security Scanner

> **Check a link before you trust it.**

PhishGuard is a **rule-based URL security scanner** designed to analyze URLs for common characteristics associated with suspicious or potentially malicious links.

Instead of opening or visiting the submitted website, PhishGuard examines the **URL structure itself** and generates an explainable risk assessment based on configurable security rules.

---

## 📌 Project Overview

Phishing attacks often use deceptive URLs to trick users into visiting fake login pages, submitting credentials, or providing sensitive information.

PhishGuard provides a simple way to inspect a URL before visiting it.

The application:

- Accepts a URL from the user
- Parses and normalizes the URL
- Extracts important URL components
- Applies multiple security rules
- Calculates a heuristic risk score
- Assigns a risk level
- Explains the indicators that were detected
- Stores previous scan results in a SQLite database
- Displays recent scan history through the web interface

### Basic Workflow

```text
                User enters URL
                       │
                       ▼
                Flask Web App
                       │
                       ▼
                URL Normalization
                       │
                       ▼
                 URL Parsing
                       │
                       ▼
                Rule-Based Engine
                       │
          ┌────────────┴────────────┐
          ▼                         ▼
   Security Indicators       Suspicious Patterns
          │                         │
          └────────────┬────────────┘
                       ▼
                 Risk Scoring
                       │
                       ▼
              Risk Classification
                       │
          ┌────────────┴────────────┐
          ▼                         ▼
      Result Page              SQLite Database
                                      │
                                      ▼
                               Scan History
