import streamlit as st
import hashlib
import email
from email import policy
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import quote_plus
import pandas as pd
import io
from pypdf import PdfReader

def extract_pdf_meta(payload_bytes):
    try:
        reader = PdfReader(io.BytesIO(payload_bytes))
        meta = reader.metadata or {}
        return {
            "Author": str(meta.get("/Author", "None")),
            "Creator": str(meta.get("/Creator", "None")),
            "Producer": str(meta.get("/Producer", "None")),
            "CreationDate": str(meta.get("/CreationDate", "None"))
        }
    except Exception:
        return {"Info": "Could not parse PDF metadata"}

def render_tab3():
    st.subheader("⚖️ Multi-Suspect Case Correlator & Legal Preservation Builder")
    st.write("Correlate multiple suspect accounts, inspect PDF attachment author metadata, compute SHA-256 chain-of-custody hashes, and format technical preservation annexures.")

    # --- 1. MULTI-ACCOUNT CORRELATION & GOOGLE DORK PIVOTS ---
    st.markdown("### 1. Multi-Suspect Account & Stylometry Correlator")
    col1, col2 = st.columns(2)
    with col1:
        email_a = st.text_input("Suspect Email A:", placeholder="suspect1@gmail.com").strip().lower()
        text_a = st.text_area("Paste Email A Subject & Body Text:", height=130, key="text_a")
    with col2:
        email_b = st.text_input("Suspect Email B:", placeholder="suspect2@gmail.com").strip().lower()
        text_b = st.text_area("Paste Email B Subject & Body Text:", height=130, key="text_b")

    if email_a or email_b:
        st.markdown("#### Instant OSINT Pivot Links (Google Dorks)")
        for target in [e for e in [email_a, email_b] if "@" in e]:
            user_root = target.split("@")[0]
            q_exact = quote_plus(f'"{target}"')
            q_ke = quote_plus(f'"{user_root}" site:ke')
            q_li = quote_plus(f'"{user_root}" site:linkedin.com')
            st.markdown(
                f"**{target}** -> "
                f"[Exact Email Search](https://google.com{q_exact}) | "
                f"[Kenya (.ke) Web Footprint](https://google.com{q_ke}) | "
                f"[LinkedIn Mentions](https://google.com{q_li})"
            )

    if text_a.strip() and text_b.strip():
        similarity = round(SequenceMatcher(None, text_a.lower(), text_b.lower()).ratio() * 100, 1)
        st.metric("Writing Style / Content Similarity Score", f"{similarity}%")
        if similarity >= 45.0:
            st.warning("⚠️ HIGH TEXTUAL OVERLAP: Significant phrasing or structural similarity detected between both messages.")
        else:
            st.info("Low direct wording overlap (check timestamps and platform registrations for behavioral correlation).")

    st.divider()

    # --- 2. BATCH .EML EVIDENCE & ATTACHMENT METADATA EXTRACTOR ---
    st.markdown("### 2. Batch .EML Chain-of-Custody & Attachment Metadata")
    st.write("Upload multiple `.eml` evidence files to extract exact UTC timestamps, Message-IDs, SHA-256 hashes, and hidden PDF author tags.")

    eml_files = st.file_uploader("Upload One or More .EML Files", type=["eml"], accept_multiple_files=True)
    case_ref = st.text_input("Case / OB Reference Number:", placeholder="e.g., OB No. 31/24/10/2026")

    if eml_files:
        evidence_rows = []
        attachment_rows = []

        for f in eml_files:
            raw_bytes = f.read()
            file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            msg = email.message_from_bytes(raw_bytes, policy=policy.default)

            raw_date = str(msg.get("Date", ""))
            utc_str = "Unparsed"
            try:
                dt = parsedate_to_datetime(raw_date)
                utc_str = dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            except Exception:
                utc_str = raw_date

            evidence_rows.append({
                "Evidence File": f.name,
                "From": str(msg.get("From", "Unknown")),
                "To": str(msg.get("To", "Unknown")),
                "Subject": str(msg.get("Subject", "Unknown")),
                "Exact Timestamp (UTC)": utc_str,
                "Message-ID": str(msg.get("Message-ID", "Missing")),
                "File SHA-256": file_sha256
            })

            if msg.is_multipart():
                for part in msg.walk():
                    fname = part.get_filename()
                    if fname:
                        payload = part.get_payload(decode=True) or b""
                        att_info = {
                            "Source EML": f.name,
                            "Attachment": fname,
                            "SHA-256": hashlib.sha256(payload).hexdigest(),
                            "Hidden Metadata": "N/A"
                        }
                        if fname.lower().endswith(".pdf"):
                            att_info["Hidden Metadata"] = str(extract_pdf_meta(payload))
                        attachment_rows.append(att_info)

        ev_df = pd.DataFrame(evidence_rows)
        st.dataframe(ev_df, use_container_width=True)

        if attachment_rows:
            st.markdown("#### Extracted Attachment Forensics (Hidden PDF Author/Software)")
            st.dataframe(pd.DataFrame(attachment_rows), use_container_width=True)

        # --- 3. GENERATE LEGAL PRESERVATION ANNEXURE ---
        annexure_lines = [
            "DIGITAL FORENSIC TECHNICAL PRESERVATION & DISCLOSURE ANNEXURE",
            "============================================================",
            f"Case Reference: {case_ref or 'Not Specified'}",
            f"Generated On (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            "",
            "1. TARGET ACCOUNTS & TECHNICAL IDENTIFIERS (FOR ISP / ESP PRESERVATION)",
            "-----------------------------------------------------------------------"
        ]
        for row in evidence_rows:
            annexure_lines.extend([
                f"Evidence File : {row['Evidence File']}",
                f"Sender (From) : {row['From']}",
                f"Recipient (To): {row['To']}",
                f"Subject       : {row['Subject']}",
                f"Timestamp UTC : {row['Exact Timestamp (UTC)']}",
                f"Message-ID    : {row['Message-ID']}",
                f"SHA-256 Hash  : {row['File SHA-256']}",
                "-" * 60
            ])

        annexure_lines.extend([
            "",
            "2. REQUESTED SUBSCRIBER & LOG RECORDS",
            "-------------------------------------",
            "- Basic Subscriber Information (Name, secondary/recovery email, linked phone numbers)",
            "- Account creation timestamp and originating registration IP address",
            "- Recent authentication/login IP logs with exact UTC timestamps and user-agent strings"
        ])

        st.download_button(
            label="⚖️ Download Technical Preservation Annexure (.txt)",
            data="\n".join(annexure_lines),
            file_name=f"preservation_annexure_{case_ref.replace('/', '_') if case_ref else 'case'}.txt",
            mime="text/plain"
        )
