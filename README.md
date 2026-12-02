
# SentinelLite
### File Integrity Monitoring Tool

![Python](https://img.shields.io/badge/Python-3.13-blue?logo=python&logoColor=white)
![Algorithm](https://img.shields.io/badge/Hashing-SHA--256-green)
![Tests](https://github.com/yethmijayaratne/SentinelLite/actions/workflows/tests.yml/badge.svg)
![GitHub last commit](https://img.shields.io/github/last-commit/yethmijayaratne/SentinelLite)
![GitHub repo size](https://img.shields.io/github/repo-size/yethmijayaratne/SentinelLite)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

SentinelLite is a Python-based File Integrity Monitoring (FIM) tool designed to detect unauthorized changes to files through cryptographic hashing.

It establishes a trusted baseline of file hashes and compares subsequent scans against that baseline to identify potential integrity violations.

## Features

- **SHA-256 Hashing:** Uses SHA-256 to calculate file hashes.
- **Baseline Creation:** Generates a baseline containing file paths and their corresponding hashes.
- **Reliable Baseline Creation:** Writes baselines atomically and refuses incomplete scans.
- **Recursive Scanning:** Scans files across nested directories.
- **Change Detection:** Identifies modified, newly created, and deleted files.
- **Error Handling:** Handles invalid paths, missing baselines, and file access errors.
- **Automated Testing:** Includes unit tests for core monitoring functionality.

## Getting Started

### Prerequisites
- Python 3.13 or later

### Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/yethmijayaratne/SentinelLite.git
   ```

2. Navigate into the project:

   ```bash
   cd SentinelLite
   ```

3. Run SentinelLite:

   ```bash
   py main.py
   ```

### Usage

1. Select `1` to create a file integrity baseline.
2. Enter the folder path you want to monitor.
3. Select `2` to verify file integrity.
4. Review the scan report for modified, new, and deleted files.

## Running Tests

Run the automated unit tests using:

```bash
py -m unittest discover -s tests -v
```

## Technologies Used

- Python
- SHA-256 (hashlib)
- JSON
- pathlib and os
- unittest
- GitHub Actions

## Project Status

SentinelLite is currently under development, with additional monitoring and security features planned.

## Author

**Yethmi Jayaratne**

GitHub: [@yethmijayaratne](https://github.com/yethmijayaratne)
