import streamlit as st
import hashlib
import requests
import dns.resolver
import re
import email
from email import policy
from email.utils import parseaddr, parsedate_to_datetime
from datetime import datetime, timezone
import pandas as pd
import subprocess
import json

st.set_page_config(page_title="Email Forensic & OSINT Workstation", layout="wide")
st.title("🔬 Expert Email OSINT & Forensic Workstation")
st.caption("Deep-dive email reconnaissance, account discovery, .EML header tracing, spoofing detection, and IOC extraction.")

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "throwawaymail.com", "yopmail.com", "sharklasers.com", "getnada.com",
    "dispostable.com", "fakeinbox.com", "trashmail.com", "temp-mail.org"
}

ROLE_PREFIXES = {"admin", "support", "info", "sales", "billing", "hr", "contact", "security", "noreply", "no-reply"}

tab1, tab2 = st.tabs([
    "🎯 1. Email Address OSINT & Account Discovery",
    "📨 2. Deep .EML & Header Forensics (Spoofing & IP Trace)"
])

# ==============================================================================
# TAB 1: EMAIL ADDRESS OSINT & INFRASTRUCTURE PROFILER
# ==============================================================================
with tab1:
    st.subheader("Target Email Intelligence & Footprint Analysis")
    col_in1, col_in2 = st.columns([3, 1])
    with col_in1:
        target_email = st.text_input("Enter Target Email Address:", placeholder="suspect@example.com").strip().lower()
    with col_in2:
        run_holehe = st.checkbox("Run Live Account Scan (holehe)", value=True, help="Checks 100+ platforms for registered accounts. Takes ~15-25 seconds.")

    if st.button("🚀 Execute Full Email OSINT Scan") and target_email:
        if "@" not in target_email or "." not in target_email.split("@")[-1]:
            st.error("Invalid email syntax. Please enter a valid email address.")
        else:
            local_part, domain = target_email.split("@", 1)
            st.info(f"Investigating Target: **{target_email}** | Domain: **{domain}**")

            # --- 1. CLASSIFICATION & RISK FLAGS ---
            st.markdown("### 1. Address Classification & Risk Assessment")
            is_disposable = domain in DISPOSABLE_DOMAINS
            is_role = local_part in ROLE_PREFIXES
            md5_hash = hashlib.md5(target_email.encode("utf-8")).hexdigest()
            sha256_hash = hashlib.sha256(target_email.encode("utf-8")).hexdigest()

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Address Type", "Role-Based" if is_role else "Personal / Individual")
            c2.metric("Disposable / Burner", "YES (High Risk)" if is_disposable else "No")
            c3.metric("MD5 Hash (Gravatar)", md5_hash[:12] + "...")
            c4.metric("Domain", domain)

            if is_disposable:
                st.error("🚨 BURNER EMAIL DETECTED: This domain belongs to a known temporary/disposable email provider.")

            # --- 2. GRAVATAR & PUBLIC PROFILE ---
            st.markdown("### 2. Public Identity & Gravatar Profile Lookup")
            try:
                grav_url = "/".join(["https:/", "https://gravatar.com", f"{md5_hash}.json"])
                g_resp = requests.get(grav_url, timeout=5)
                if g_resp.status_code == 200:
                    entry = g_resp.json().get("entry", [{}])[0]
                    st.success("✅ Public Gravatar Profile Found!")
                    gcol1, gcol2 = st.columns([1, 3])
                    with gcol1:
                        if entry.get("thumbnailUrl"):
                            st.image(entry["thumbnailUrl"], width=120)
                    with gcol2:
                        st.json({
                            "Display Name": entry.get("displayName"),
                            "Preferred Username": entry.get("preferredUsername"),
                            "Profile URL": entry.get("profileUrl"),
                            "About Me": entry.get("aboutMe"),
                            "Current Location": entry.get("currentLocation"),
                            "Linked Accounts": entry.get("accounts", [])
                        })
                else:
                    st.write("No public Gravatar profile linked to this email hash.")
            except Exception as e:
                st.write(f"Gravatar lookup skipped: {e}")

            # --- 3. MAIL INFRASTRUCTURE & SPOOFING SECURITY (MX, SPF, DMARC) ---
            st.markdown("### 3. Mail Server & Anti-Spoofing Security Audit")
            dns_audit = {}
            for rtype in ["MX", "TXT"]:
                try:
                    ans = dns.resolver.resolve(domain, rtype, lifetime=4)
                    dns_audit[rtype] = [r.to_text() for r in ans]
                except Exception:
                    dns_audit[rtype] = ["None found"]

            try:
                dmarc_ans = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=4)
                dns_audit["DMARC"] = [r.to_text() for r in dmarc_ans]
            except Exception:
                dns_audit["DMARC"] = ["No DMARC policy found (Vulnerable to spoofing)"]

            st.json(dns_audit)

            # --- 4. LIVE ACCOUNT DISCOVERY (HOLEHE) ---
            found_accounts = []
            if run_holehe:
                st.markdown("### 4. Registered Online Accounts (Holehe Engine)")
                with st.spinner("Probing public registration endpoints across platforms..."):
                    try:
                        proc = subprocess.run(
                            ["holehe", target_email, "--only-used", "--no-color"],
                            capture_output=True, text=True, timeout=45
                        )
                        lines = proc.stdout.splitlines()
                        for line in lines:
                            if "[+]" in line:
                                clean_site = line.replace("[+]", "").strip()
                                if clean_site and "Email used" not in clean_site:
                                    found_accounts.append(clean_site)

                        if found_accounts:
                            st.success(f"🎯 Found **{len(found_accounts)}** platform(s) where this email is registered:")
                            st.dataframe(pd.DataFrame({"Registered Platform": found_accounts}), use_container_width=True)
                        else:
                            st.warning("No public platform registrations confirmed (or rate-limited by target endpoints).")
                    except Exception as e:
                        st.error(f"Account scan error: {e}")

            # --- 5. EXPORTABLE FORENSIC REPORT ---
            report_md = f"""# EMAIL OSINT FORENSIC REPORT
- **Target Email:** {target_email}
- **SHA-256 Hash:** {sha256_hash}
- **MD5 Hash:** {md5_hash}
- **Timestamp (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}
- **Disposable Domain:** {is_disposable}
- **Role-Based Address:** {is_role}

## Mail Infrastructure & DNS
{json.dumps(dns_audit, indent=2)}

## Confirmed Registered Platforms
{chr(10).join(['- ' + acc for acc in found_accounts]) if found_accounts else 'None detected or scan skipped.'}
"""
            st.download_button(
                label="📥 Download Email OSINT Case Report (.md)",
                data=report_md,
                file_name=f"email_osint_{local_part}_{domain}.md",
                mime="text/markdown"
            )

# ==============================================================================
# TAB 2: DEEP .EML & RAW EMAIL HEADER FORENSICS
# ==============================================================================
with tab2:
    st.subheader("Deep Email Header Forensics, Spoofing Audit & IOC Extraction")
    st.write("Upload an `.eml` email file or paste raw email headers (e.g., Gmail → More → *Show original* → *Copy to clipboard*).")

    eml_file = st.file_uploader("Upload .EML Email File", type=["eml", "txt"])
    raw_headers_input = st.text_area("Or Paste Raw Email Headers / Full Source Here:", height=200, placeholder="Received: from https://example.com ...")

    raw_data = None
    if eml_file:
        raw_data = eml_file.read().decode("utf-8", errors="replace")
    elif raw_headers_input.strip():
        raw_data = raw_headers_input

    if st.button("🔬 Analyze Email Forensics") and raw_data:
        msg = email.message_from_string(raw_data, policy=policy.default)

        # --- 1. SPOOFING & IDENTITY MISMATCH AUDIT ---
        st.markdown("### 1. Sender Identity & Spoofing Analysis")
        from_hdr = str(msg.get("From", "Missing"))
        return_path = str(msg.get("Return-Path", "Missing"))
        reply_to = str(msg.get("Reply-To", "Missing"))
        subject = str(msg.get("Subject", "Missing"))
        date_hdr = str(msg.get("Date", "Missing"))
        message_id = str(msg.get("Message-ID", "Missing"))
        x_mailer = str(msg.get("X-Mailer", msg.get("User-Agent", "Not disclosed")))

        _, from_addr = parseaddr(from_hdr)
        _, return_addr = parseaddr(return_path)
        _, reply_addr = parseaddr(reply_to)

        from_dom = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
        ret_dom = return_addr.split("@")[-1].lower() if "@" in return_addr else ""
        rep_dom = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""

        if from_dom and rep_dom and from_dom != rep_dom:
            st.error(f"🚨 REPLY-TO SPOOFING ALERT: Visible sender is `{from_addr}`, but replies route to a different domain (`{reply_addr}`)!")
        if from_dom and ret_dom and from_dom != ret_dom:
            st.warning(f"⚠️ RETURN-PATH MISMATCH: `From` domain (`{from_dom}`) differs from bounce `Return-Path` domain (`{ret_dom}`). Common in bulk mailers or spoofed emails.")

        st.json({
            "Subject": subject,
            "Date": date_hdr,
            "From (Visible)": from_hdr,
            "Return-Path (Bounce)": return_path,
