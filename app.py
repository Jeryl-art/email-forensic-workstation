import streamlit as st
import hashlib
import requests
import dns.resolver
import pandas as pd
import subprocess
import json
from datetime import datetime, timezone
from forensics_tab2 import render_tab2
from case_correlator import render_tab3

st.set_page_config(page_title="Email Forensic & OSINT Workstation", layout="wide")
st.title("🔬 Expert Email OSINT & Forensic Workstation")
st.caption("Deep-dive email reconnaissance, account discovery, .EML header tracing, spoofing detection, and legal preservation.")

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "throwawaymail.com", "yopmail.com", "sharklasers.com", "getnada.com",
    "dispostable.com", "fakeinbox.com", "trashmail.com", "temp-mail.org"
}

ROLE_PREFIXES = {"admin", "support", "info", "sales", "billing", "hr", "contact", "security", "noreply", "no-reply"}

tab1, tab2, tab3 = st.tabs([
    "🎯 1. Email OSINT & Account Discovery",
    "📨 2. Deep .EML & Header Forensics",
    "⚖️ 3. Multi-Suspect Correlator & Legal Preservation"
])

with tab1:
    st.subheader("Target Email Intelligence & Footprint Analysis")
    col_in1, col_in2 = st.columns([3, 1])
    with col_in1:
        target_email = st.text_input("Enter Target Email Address:", placeholder="suspect@example.com").strip().lower()
    with col_in2:
        run_holehe = st.checkbox("Run Live Account Scan (holehe)", value=True)

    if st.button("🚀 Execute Full Email OSINT Scan") and target_email:
        if "@" not in target_email or "." not in target_email.split("@")[-1]:
            st.error("Invalid email syntax. Please enter a valid email address.")
        else:
            local_part, domain = target_email.split("@", 1)
            st.info(f"Investigating Target: **{target_email}** | Domain: **{domain}**")

            st.markdown("### 1. Address Classification & Risk Assessment")
            is_disposable = domain in DISPOSABLE_DOMAINS
            is_role = local_part in ROLE_PREFIXES
            md5_hash = hashlib.md5(target_email.encode("utf-8")).hexdigest()
            sha256_hash = hashlib.sha256(target_email.encode("utf-8")).hexdigest()

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Address Type", "Role-Based" if is_role else "Personal / Individual")
            c2.metric("Disposable / Burner", "YES (High Risk)" if is_disposable else "No")
            c3.metric("MD5 Hash", md5_hash[:12] + "...")
            c4.metric("Domain", domain)

            if is_disposable:
                st.error("BURNER EMAIL DETECTED: Known temporary/disposable email provider.")

            st.markdown("### 2. Public Identity & Gravatar Profile Lookup")
            try:
                grav_url = "/".join(["https:/", "gravatar.com", f"{md5_hash}.json"])
                g_resp = requests.get(grav_url, timeout=5)
                if g_resp.status_code == 200:
                    entry = g_resp.json().get("entry", [{}])[0]
                    st.success("Public Gravatar Profile Found!")
                    st.json({
                        "Display Name": entry.get("displayName"),
                        "Username": entry.get("preferredUsername"),
                        "Profile URL": entry.get("profileUrl"),
                        "About Me": entry.get("aboutMe"),
                        "Location": entry.get("currentLocation")
                    })
                else:
                    st.write("No public Gravatar profile linked to this email hash.")
            except Exception as e:
                st.write(f"Gravatar lookup skipped: {e}")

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

            found_accounts = []
            if run_holehe:
                st.markdown("### 4. Registered Online Accounts (Holehe Engine)")
                with st.spinner("Probing public registration endpoints across platforms..."):
                    try:
                        proc = subprocess.run(
                            ["holehe", target_email, "--only-used", "--no-color"],
                            capture_output=True, text=True, timeout=45
                        )
                        for line in proc.stdout.splitlines():
                            if "[+]" in line:
                                clean_site = line.replace("[+]", "").strip()
                                if clean_site and "Email used" not in clean_site:
                                    found_accounts.append(clean_site)

                        if found_accounts:
                            st.success(f"Found **{len(found_accounts)}** platform(s) where this email is registered:")
                            st.dataframe(pd.DataFrame({"Registered Platform": found_accounts}), use_container_width=True)
                        else:
                            st.warning("No public platform registrations confirmed (or rate-limited).")
                    except Exception as e:
                        st.error(f"Account scan error: {e}")

            report_md = f"Target: {target_email}\nSHA256: {sha256_hash}\nDisposable: {is_disposable}\nDNS: {json.dumps(dns_audit)}\nAccounts: {', '.join(found_accounts)}"
            st.download_button(
                label="📥 Download Case Report (.txt)",
                data=report_md,
                file_name=f"email_osint_{local_part}.txt",
                mime="text/plain"
            )

with tab2:
    render_tab2()

with tab3:
    render_tab3()
