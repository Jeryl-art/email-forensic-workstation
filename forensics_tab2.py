import streamlit as st
import hashlib
import requests
import re
import email
from email import policy
from email.utils import parseaddr
import pandas as pd

def render_tab2():
    st.subheader("Deep Email Header Forensics, Spoofing Audit & IOC Extraction")
    st.write("Upload an .eml email file or paste raw email headers (e.g., Gmail -> More -> Show original -> Copy to clipboard).")

    eml_file = st.file_uploader("Upload .EML Email File", type=["eml", "txt"])
    raw_headers_input = st.text_area("Or Paste Raw Email Headers / Full Source Here:", height=200)

    raw_data = None
    if eml_file:
        raw_data = eml_file.read().decode("utf-8", errors="replace")
    elif raw_headers_input.strip():
        raw_data = raw_headers_input

    if st.button("🔬 Analyze Email Forensics") and raw_data:
        msg = email.message_from_string(raw_data, policy=policy.default)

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
            st.error(f"REPLY-TO SPOOFING ALERT: Visible sender is {from_addr}, but replies route to {reply_addr}!")
        if from_dom and ret_dom and from_dom != ret_dom:
            st.warning(f"RETURN-PATH MISMATCH: From domain ({from_dom}) differs from Return-Path domain ({ret_dom}).")

        identity_data = {
            "Subject": subject,
            "Date": date_hdr,
            "From": from_hdr,
            "Return-Path": return_path,
            "Reply-To": reply_to,
            "Message-ID": message_id,
            "Client": x_mailer
        }
        st.json(identity_data)

        st.markdown("### 2. Cryptographic Authentication Headers")
        auth_results = msg.get_all("Authentication-Results") or ["No Authentication-Results header found"]
        received_spf = msg.get_all("Received-SPF") or ["No Received-SPF header found"]
        dkim_sig = msg.get_all("DKIM-Signature")
        auth_data = {
            "Authentication-Results": auth_results,
            "Received-SPF": received_spf,
            "DKIM-Present": "Yes" if dkim_sig else "No"
        }
        st.json(auth_data)

        st.markdown("### 3. Hop-by-Hop Server Routing & Originating IP Trace")
        received_headers = msg.get_all("Received") or []
        if received_headers:
            hops = []
            for idx, hop in enumerate(reversed(received_headers), 1):
                ips = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", hop)
                public_ips = [ip for ip in ips if not ip.startswith(("127.", "10.", "192.168.", "172.16."))]
                hops.append({
                    "Hop": idx,
                    "Public IPs": ", ".join(public_ips) if public_ips else "Internal/None",
                    "Server Trace": hop.strip()[:250]
                })
            st.dataframe(pd.DataFrame(hops), use_container_width=True)

            first_ip = next((h["Public IPs"].split(",")[0].strip() for h in hops if h["Public IPs"] != "Internal/None"), None)
            if first_ip:
                st.info(f"Earliest Public Originating IP Detected: **{first_ip}**")
                try:
                    geo_url = "/".join(["https:/", "ipwho.is", first_ip])
                    geo = requests.get(geo_url, timeout=5).json()
                    conn = geo.get("connection", {})
                    st.json({
                        "Originating IP": first_ip,
                        "ISP": conn.get("isp", "Unknown"),
                        "Org": conn.get("org", "Unknown"),
                        "Country": geo.get("country", "Unknown"),
                        "City": geo.get("city", "Unknown")
                    })
                except Exception:
                    st.write("Could not geolocate originating IP.")
        else:
            st.warning("No Received routing headers found in the pasted text.")

        st.markdown("### 4. Extracted Indicators of Compromise (URLs & Attachments)")
        urls_found = list(set(re.findall(r"https?://[^\s<>\"']+", raw_data)))
        attachments = []
        if msg.is_multipart():
            for part in msg.walk():
                filename = part.get_filename()
                if filename:
                    payload = part.get_payload(decode=True) or b""
                    attachments.append({
                        "Filename": filename,
                        "Type": part.get_content_type(),
                        "Bytes": len(payload),
                        "SHA-256": hashlib.sha256(payload).hexdigest()
                    })

        c1, c2 = st.columns(2)
        with c1:
            st.write(f"**Embedded URLs ({len(urls_found)}):**")
            st.json(urls_found[:25] if urls_found else ["No URLs extracted"])
        with c2:
            st.write(f"**Attachments & Hashes ({len(attachments)}):**")
            st.json(attachments if attachments else ["No attachments found"])
