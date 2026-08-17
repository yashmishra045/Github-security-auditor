# GitHub Security Auditor 🔐

A security auditing tool designed to analyze GitHub repositories and identify
security, configuration, dependency, and repository-governance risks.

The tool performs multiple automated audits and generates security reports
through a web-based dashboard.

---

## 🚀 Features

### 🔍 Repository Security Audits

- Access Control Audit
- Branch & Pull Request Protection Audit
- CI/CD GitHub Actions Security Audit
- Code Commit Review Audit
- Configuration Visibility Audit
- Dependency & Package Vulnerability Audit
- Secret Scanning & Leak Detection
- SBOM (Software Bill of Materials) Generation
- Repository Security Analysis

### 📊 Security Dashboard

The project provides a web interface to:

- View audit results
- Track security issues
- Analyze repository security status
- View audit reports
- Monitor audit statistics
- Review SBOM information

---

## 🏗️ Project Architecture

```text
GitHub Repository
       │
       ▼
┌──────────────────────┐
│ GitHub Security      │
│ Auditor              │
└──────────┬───────────┘
           │
           ▼
 ┌─────────────────────┐
 │ Security Audits     │
 ├─────────────────────┤
 │ Access Control      │
 │ Branch Protection   │
 │ CI/CD Security      │
 │ Code Review         │
 │ Dependencies        │
 │ Secret Scanning     │
 │ Configuration       │
 │ SBOM                │
 └──────────┬──────────┘
            │
            ▼
     ┌───────────────┐
     │ Audit Engine  │
     └───────┬───────┘
             │
             ▼
     ┌───────────────┐
     │ Reports / DB  │
     └───────┬───────┘
             │
             ▼
       Web Dashboard
