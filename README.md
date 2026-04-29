# ScanGuard

Red Skull terminal recon and reporting for Kali Linux.

```text
        _______
     .-'       '-.
    /   _     _   \
   |   (x)   (x)   |
   |       ^       |
   |    \_____/    |
    \             /
     '-._____.-'

RED SKULL made by shaurya harkar
```

Use ScanGuard only on systems you are authorized to assess.

## Kali Start

```bash
sudo apt update
sudo apt install -y python3-pip nmap nikto whatweb curl gobuster
python3 -m pip install -e .
```

Optional tools:

```bash
sudo apt install -y nuclei feroxbuster seclists
```

## First Run

```bash
scanguard init college-site
cd college-site
export GROQ_API_KEY="your_groq_key"
scanguard config set provider groq
scanguard config set model llama-3.3-70b-versatile
scanguard prompt edit-groq-system
```

## Start Recon

```bash
scanguard recon https://target.example --yes
```

ScanGuard runs the Kali tools one after another, saves raw output under `.scanguard/evidence/recon_*`, imports parser-ready output, analyzes findings, and writes Markdown plus JSON reports.

After recon finishes, the terminal prompts whether to continue with safe further investigation such as path enumeration and additional defensive template checks.

## Talk To AI

```bash
scanguard chat
```

One-shot mode:

```bash
scanguard chat "summarize the highest risk findings and suggest safe next checks"
```

## Included Commands

```bash
scanguard tools
scanguard doctor
scanguard status
scanguard recon https://target.example
scanguard chat
scanguard prompt show
scanguard prompt edit
scanguard prompt edit-groq-system
scanguard report --format markdown --out report.md
scanguard report --format json --out findings.json
```

## Tools Used

```text
nmap       service and version enumeration
whatweb    web technology fingerprinting
nikto      web hardening checks
nuclei     defensive template checks
curl       HTTP header capture
gobuster   optional path enumeration
feroxbuster optional path enumeration fallback
```
