import streamlit as st
import pandas as pd
import ipaddress
import re
import io
from urllib.parse import urlparse
from datetime import datetime

# =====================================================
# 1. PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="CyberShield CTI | Enterprise",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# =====================================================
# 2. PROFESSIONAL FRONTEND DESIGN
# =====================================================

st.markdown("""
<style>
.stApp {
    background-color: #0B1220;
    color: #F8FAFC;
}
[data-testid="stSidebar"] {
    background-color: #111C30;
    border-right: 1px solid #263B55;
}
.block-container {
    padding-top: 1.8rem;
    max-width: 1500px;
}
h1, h2, h3 {
    color: #F8FAFC !important;
}
p, label, .stMarkdown {
    color: #CBD5E1;
}
.metric-card {
    background: linear-gradient(135deg,#17243A,#1E3350);
    border: 1px solid #294766;
    border-radius: 14px;
    padding: 20px;
    min-height: 105px;
}
.metric-label {
    color: #94A3B8;
    font-size: 13px;
}
.metric-number {
    color: #38BDF8;
    font-size: 30px;
    font-weight: 700;
}
.panel {
    background: #131F33;
    border: 1px solid #263B55;
    border-radius: 12px;
    padding: 18px;
}
div.stButton > button {
    background: #0284C7;
    color: white;
    border: 0;
    border-radius: 8px;
    font-weight: 600;
    min-height: 42px;
}
div.stButton > button:hover {
    background: #0369A1;
    color: white;
}
hr {
    border-color: #263B55;
}
</style>
""", unsafe_allow_html=True)

# =====================================================
# 3. DEMONSTRATION THREAT INTELLIGENCE DATABASE
# =====================================================

# All entries below are illustrative training records.
# They are NOT verified malicious indicators.

THREAT_DATABASE = {
    "192.0.2.10": {
        "risk": "High",
        "score": 90,
        "confidence": 85,
        "category": "Simulated suspicious activity",
        "campaign": "Demo Campaign Alpha",
        "source": "Local demonstration feed",
        "description": "Illustrative high-risk training record.",
        "recommendation": "Review relevant security logs and investigate the context."
    },
    "198.51.100.20": {
        "risk": "Medium",
        "score": 55,
        "confidence": 60,
        "category": "Simulated unusual activity",
        "campaign": "Demo Campaign Beta",
        "source": "Local demonstration feed",
        "description": "Illustrative medium-risk training record.",
        "recommendation": "Monitor the indicator and correlate with other evidence."
    },
    "203.0.113.25": {
        "risk": "High",
        "score": 85,
        "confidence": 80,
        "category": "Simulated suspicious activity",
        "campaign": "Demo Campaign Gamma",
        "source": "Local demonstration feed",
        "description": "Illustrative high-risk training record.",
        "recommendation": "Review related events before making a security decision."
    },
    "example.com": {
        "risk": "Unclassified",
        "score": 0,
        "confidence": 0,
        "category": "Reserved example domain",
        "campaign": "No associated campaign",
        "source": "Educational reference",
        "description": "A reserved example domain. This is not a live reputation check.",
        "recommendation": "Use trusted intelligence sources for a real assessment."
    }
}

# =====================================================
# 4. SESSION STORAGE
# =====================================================

if "history" not in st.session_state:
    st.session_state.history = []


    # =====================================================
# 5. IOC VALIDATION BACKEND
# =====================================================

def identify_ioc(value):

    value = value.strip()

    # IPv4 and IPv6 detection
    try:
        ipaddress.ip_address(value)
        return "IP Address"
    except ValueError:
        pass

    # File hashes
    if re.fullmatch(r"[a-fA-F0-9]{32}", value):
        return "MD5 Hash"

    if re.fullmatch(r"[a-fA-F0-9]{40}", value):
        return "SHA-1 Hash"

    if re.fullmatch(r"[a-fA-F0-9]{64}", value):
        return "SHA-256 Hash"

    # Email
    if re.fullmatch(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        value
    ):
        return "Email"

    # URL detection, including URLs without a scheme
    candidate = value

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate

    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname

        if (
            parsed.scheme.lower() in ("http", "https")
            and hostname
            and "." in hostname
        ):
            # Validate port syntax
            _ = parsed.port

            return "URL"

    except ValueError:
        pass

    # Domain detection
    domain_pattern = (
        r"(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}"
        r"[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}"
    )

    if re.fullmatch(domain_pattern, value):
        return "Domain"

    return "Invalid"

# =====================================================
# 6. THREAT ENRICHMENT BACKEND
# =====================================================
# =====================================================
# 6. UNIVERSAL IP AND URL THREAT ANALYSIS
# =====================================================

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update",
    "account", "signin", "password", "confirm",
    "banking", "wallet", "payment", "unlock",
    "prize", "claim", "urgent", "security"
]

SHORTENER_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "shorturl.at"
]


def analyze_url_patterns(value):

    candidate = value.strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate

    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").lower()

    score = 0
    reasons = []

    # HTTP check
    if parsed.scheme.lower() == "http":
        score += 10
        reasons.append("Uses HTTP instead of HTTPS.")

    # Suspicious keyword check
    url_text = (hostname + parsed.path).lower()

    matched = [
        word for word in SUSPICIOUS_KEYWORDS
        if re.search(
            r"(?<![a-z0-9])" + re.escape(word) +
            r"(?![a-z0-9])",
            url_text
        )
    ]

    if matched:
        score += min(len(matched), 3) * 10
        reasons.append(
            "Suspicious keywords: " + ", ".join(matched)
        )

    # Multiple hyphens
    if hostname.count("-") >= 2:
        score += 10
        reasons.append("Multiple hyphens in hostname.")

    # Excessive subdomains
    if len(hostname.split(".")) > 4:
        score += 10
        reasons.append("Excessive subdomains.")

    # IP address used as hostname
    try:
        ipaddress.ip_address(hostname)
        score += 25
        reasons.append("IP address used as URL hostname.")
    except ValueError:
        pass

    # Punycode check
    if "xn--" in hostname:
        score += 20
        reasons.append("Punycode hostname detected.")

    # URL user information
    if parsed.username is not None:
        score += 20
        reasons.append("URL contains user information before @.")

    # URL shortener
    if hostname in SHORTENER_DOMAINS:
        score += 15
        reasons.append("URL shortener detected.")

    # Long URL
    if len(candidate) > 100:
        score += 10
        reasons.append("Unusually long URL.")

    # Reserved example domain
    if hostname == "example.com" or hostname.endswith(".example.com"):
        reasons.append(
            "Reserved example domain. Not a verified malicious website."
        )

    score = min(score, 100)

    if score >= 70:
        risk = "High"
    elif score >= 35:
        risk = "Medium"
    elif score > 0:
        risk = "Low"
    else:
        risk = "Unclassified"

    return {
        "risk": risk,
        "score": score,
        "confidence": min(70, 30 + len(reasons) * 5)
                      if score > 0 else 0,
        "reasons": reasons,
        "hostname": hostname
    }


def analyze_ip(value):

    ip = ipaddress.ip_address(value)

    if ip.is_loopback:
        scope = "Loopback"
        reason = "Loopback address detected."

    elif ip.is_private:
        scope = "Private"
        reason = "Private network address detected."

    elif ip.is_link_local:
        scope = "Link-local"
        reason = "Link-local address detected."

    elif ip.is_multicast:
        scope = "Multicast"
        reason = "Multicast address detected."

    elif ip.is_reserved:
        scope = "Reserved"
        reason = "Reserved IP address detected."

    elif ip.is_global:
        scope = "Public"
        reason = "Public IP address detected."

    else:
        scope = "Special-use"
        reason = "Special-use IP address detected."

    return {
        "ip_version": f"IPv{ip.version}",
        "address_scope": scope,
        "risk": "Unclassified",
        "score": 0,
        "confidence": 0,
        "reasons": [reason],
        "category": "IP network classification",
        "source": "Local IP address analysis"
    }


def enrich_indicator(value):

    value = value.strip()
    ioc_type = identify_ioc(value)

    if ioc_type == "Invalid":
        return None

    result = {}

    # =================================
    # IP ADDRESS ANALYSIS
    # =================================

    if ioc_type == "IP Address":

        record = THREAT_DATABASE.get(value.lower())

        if record:
            result = record.copy()
            result["data_status"] = "Simulated matching record"
            result["detection_method"] = "Local threat database"
            result["reasons"] = []

        else:
            result = analyze_ip(value)
            result["data_status"] = "IP analysis completed"
            result["detection_method"] = "IP address classification"
            result["campaign"] = "No associated campaign"

            result["description"] = (
                "IP address format and network scope identified. "
                "No live malicious reputation verification performed."
            )

            result["recommendation"] = (
                "Check the IP against trusted threat intelligence "
                "sources before deciding whether it is malicious."
            )

    # =================================
    # URL AND DOMAIN ANALYSIS
    # =================================

    elif ioc_type in ("URL", "Domain"):

        candidate = value

        if ioc_type == "Domain":
            candidate = "https://" + value

        parsed = urlparse(candidate)
        hostname = (parsed.hostname or "").lower()

        record = THREAT_DATABASE.get(hostname)

        if record:

            result = record.copy()
            result["data_status"] = "Simulated matching record"
            result["detection_method"] = "Local threat database"
            result["reasons"] = []

        else:

            analysis = analyze_url_patterns(candidate)

            result = {
                "risk": analysis["risk"],
                "score": analysis["score"],
                "confidence": analysis["confidence"],
                "category": (
                    "Suspicious URL patterns"
                    if analysis["score"] > 0
                    else "No suspicious patterns identified"
                ),
                "campaign": "No associated campaign",
                "source": "Local heuristic analysis",
                "data_status": "Pattern analysis completed",
                "detection_method": "URL pattern detection",
                "reasons": analysis["reasons"],
                "description": (
                    "\n".join(
                        "- " + reason
                        for reason in analysis["reasons"]
                    )
                    if analysis["reasons"]
                    else
                    "No suspicious patterns identified. "
                    "This does not prove the URL is safe."
                ),
                "recommendation": (
                    "Verify the domain through trusted threat "
                    "intelligence sources. Avoid entering sensitive "
                    "information until its reputation is checked."
                )
            }

    # =================================
    # OTHER IOC TYPES
    # =================================

    else:

        result = {
            "risk": "Unclassified",
            "score": 0,
            "confidence": 0,
            "category": "No verified classification",
            "campaign": "No matching campaign",
            "source": "No matching local record",
            "data_status": "No matching record",
            "detection_method": "Local database lookup",
            "reasons": [],
            "description": "No matching intelligence record.",
            "recommendation": "Verify using trusted intelligence sources."
        }

    # =================================
    # COMMON INFORMATION
    # =================================

    result.update({
        "indicator": value,
        "ioc_type": ioc_type,
        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    })

    if ioc_type == "IP Address":

        ip = ipaddress.ip_address(value)

        result["ip_version"] = f"IPv{ip.version}"
        result["address_scope"] = (
            "Private" if ip.is_private
            else "Public" if ip.is_global
            else "Special-use or reserved"
        )

    else:
        result["ip_version"] = "Not applicable"
        result["address_scope"] = "Not applicable"

    return result
# =====================================================
# 7. SIDEBAR NAVIGATION
# =====================================================

st.sidebar.markdown(
    "<h1 style='color:#38BDF8;'>🛡️ CYBERSHIELD</h1>",
    unsafe_allow_html=True
)

st.sidebar.caption("ENTERPRISE THREAT INTELLIGENCE")

page = st.sidebar.radio(
    "MAIN MENU",
    [
        "Dashboard",
        "IOC Investigation",
        "Threat Intelligence",
        "Investigation History",
        "About Platform"
    ]
)

st.sidebar.divider()

st.sidebar.markdown("### System Information")
st.sidebar.success("Application: Online")
st.sidebar.info("Data source: Demonstration mode")

st.sidebar.caption(
    "This prototype does not perform live threat verification."
)

# =====================================================
# 8. HEADER
# =====================================================

st.markdown(
    "<h1 style='color:#38BDF8 !important;'>🛡️ CYBERSHIELD CTI</h1>",
    unsafe_allow_html=True
)

st.caption(
    "Enterprise Cyber Threat Intelligence Enrichment Platform"
)

st.divider()

# =====================================================
# 9. DASHBOARD
# =====================================================

if page == "Dashboard":

    st.title("Security Overview")

    history = st.session_state.history

    total = len(history)
    high = sum(x["risk"] == "High" for x in history)
    medium = sum(x["risk"] == "Medium" for x in history)
    low = sum(x["risk"] == "Low" for x in history)
    unknown = sum(x["risk"] == "Unclassified" for x in history)

    average_confidence = (
        sum(x["confidence"] for x in history) / total
        if total else 0
    )

    c1, c2, c3, c4 = st.columns(4)

    metrics = [
        (c1, "TOTAL INVESTIGATIONS", total),
        (c2, "HIGH RISK", high),
        (c3, "MEDIUM RISK", medium),
        (c4, "AVERAGE CONFIDENCE", f"{average_confidence:.1f}%")
    ]

    for column, label, number in metrics:
        with column:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">{label}</div>
                <div class="metric-number">{number}</div>
            </div>
            """, unsafe_allow_html=True)

    st.write("")
    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Threat Risk Distribution")

        risk_data = pd.DataFrame({
            "Risk Level": ["High", "Medium", "Low", "Unclassified"],
            "Investigations": [high, medium, low, unknown]
        }).set_index("Risk Level")

        st.bar_chart(
            risk_data,
            color="#38BDF8",
            height=320
        )

    with right:
        st.subheader("IOC Type Distribution")

        if history:
            type_data = pd.Series(
                [x["ioc_type"] for x in history]
            ).value_counts().rename("Count")

            st.bar_chart(
                type_data,
                color="#22C55E",
                height=320
            )
        else:
            st.info("Analyze an indicator to generate analytics.")

    st.divider()

    st.subheader("Investigation Confidence")

    if history:
        confidence_df = pd.DataFrame([
            {
                "Indicator": x["indicator"],
                "Confidence": x["confidence"]
            }
            for x in history
        ])

        st.bar_chart(
            confidence_df.set_index("Indicator"),
            color="#A78BFA",
            height=300
        )
    else:
        st.info("No investigation data available yet.")

    st.divider()

    st.subheader("Recent Investigations")

    if history:
        st.dataframe(
            pd.DataFrame(history).tail(10).iloc[::-1],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No investigations yet. Start with IOC Investigation.")

# =====================================================
# 10. IOC INVESTIGATION
# =====================================================
elif page == "IOC Investigation":
    st.title("🔍 IOC Investigation Center")

    st.write(
        "Enter an indicator to validate and enrich it "
        "using the educational intelligence database."
    )

    with st.form("investigation_form"):

        indicator = st.text_input(
            "Indicator of Compromise",
            placeholder="Enter any IPv4, IPv6,URL or domain"
        )

        submitted = st.form_submit_button(
            "ANALYZE INDICATOR",
            use_container_width=True
        )

    if submitted:

        if not indicator.strip():
            st.warning("Please enter an indicator.")

        else:
            result = enrich_indicator(indicator)

            if result is None:
                st.error(
                    "Invalid format. Please enter a valid "
                    "IP, domain, URL, email or file hash."
                )

            else:
                st.session_state.history.append(result)

                st.success("Indicator validation and enrichment completed.")

                st.subheader("Investigation Results")

                a, b, c = st.columns(3)

                a.metric("IOC Type", result["ioc_type"])
                b.metric("Risk Score", f'{result["score"]}/100')
                c.metric("Confidence", f'{result["confidence"]}%')

                st.divider()

                st.subheader("Indicator Information")

                details = {
                    "Detection Method": result["detection_method"],
                    "Detection Reasons": "; ".join(result["reasons"]) or "None",
                    "Indicator": result["indicator"],
                    "Type": result["ioc_type"],
                    "Risk Level": result["risk"],
                    "Threat Category": result["category"],
                    "Associated Campaign": result["campaign"],
                    "Intelligence Source": result["source"],
                    "Data Status": result["data_status"],
                    "IP Version": result["ip_version"],
                    "Address Scope": result["address_scope"],
                    "Analysis Time": result["timestamp"]
                }

                st.table(
                    pd.DataFrame(
                        list(details.items()),
                        columns=["Field", "Value"]
                    )
                )

                st.subheader("Threat Context")
                st.info(result["description"])

                st.subheader("Recommended Investigation")
                st.warning(result["recommendation"])

                st.caption(
                    "Risk and confidence are separate assessment fields. "
                    "A missing match does not mean an indicator is safe."
                )

                st.caption(
                    "Demonstration data only. No live reputation "
                    "verification has been performed."
                )

# =====================================================
# 11. THREAT INTELLIGENCE DATABASE
# =====================================================

elif page == "Threat Intelligence":

    st.title("📚 Threat Intelligence Repository")

    st.write(
        "Browse the sample intelligence records used by this prototype."
    )

    records = []

    for indicator, data in THREAT_DATABASE.items():
        records.append({
            "Indicator": indicator,
            "Risk": data["risk"],
            "Risk Score": data["score"],
            "Confidence": data["confidence"],
            "Category": data["category"],
            "Campaign": data["campaign"],
            "Source": data["source"]
        })

    database_df = pd.DataFrame(records)

    st.dataframe(
        database_df,
        use_container_width=True,
        hide_index=True
    )

    st.caption("All entries are illustrative training records.")

    for indicator, data in THREAT_DATABASE.items():
        with st.expander(f"View record: {indicator}"):
            st.write("**Category:**", data["category"])
            st.write("**Campaign:**", data["campaign"])
            st.write("**Description:**", data["description"])
            st.write("**Recommendation:**", data["recommendation"])

# =====================================================
# 12. INVESTIGATION HISTORY AND EXPORT
# =====================================================

elif page == "Investigation History":

    st.title("📁 Investigation History")

    history = st.session_state.history

    if history:

        history_df = pd.DataFrame(history)

        st.dataframe(
            history_df,
            use_container_width=True,
            hide_index=True
        )

        csv_data = history_df.to_csv(index=False).encode("utf-8")

        st.download_button(
            "⬇️ DOWNLOAD CSV REPORT",
            data=csv_data,
            file_name="cybershield_investigations.csv",
            mime="text/csv",
            use_container_width=True
        )

        if st.button("Clear Investigation History"):
            st.session_state.history = []
            st.rerun()

    else:
        st.info("No investigation history available.")

    st.caption(
        "History is stored in the current application session. "
        "It is not permanent database storage."
    )

# =====================================================
# 13. ABOUT PLATFORM
# =====================================================

elif page == "About Platform":

    st.title("About CyberShield CTI")

    st.subheader("Problem Statement: PS-03")

    st.write(
        "Cyber Threat Intelligence Enrichment Tool"
    )

    st.markdown("""
    ### Problem

    Raw Indicators of Compromise often lack the context
    investigators need to understand possible cyber threats.

    ### Solution

    CyberShield provides a unified interface for IOC validation,
    contextual enrichment, risk assessment and reporting.

    ### Core Capabilities

    - Multiple IOC format validation
    - Threat intelligence record matching
    - Risk and confidence presentation
    - Campaign context
    - Investigation history
    - CSV reporting

    ### Technology Stack

    - Python
    - Streamlit
    - Pandas
    - Python IP address validation
    - Regular expressions

    ### Future Enhancements

    - Live CTI API integrations
    - STIX/TAXII support
    - Persistent database
    - Authentication and access control
    - PDF reporting
    - Advanced threat analytics
    """)

    st.success("CyberShield CTI — Educational Prototype")

# =====================================================
# 14. FOOTER
# =====================================================

st.divider()

st.markdown("""
<div style="text-align:center;padding:20px;">
    <h3 style="color:#38BDF8;">🛡️ CYBERSHIELD CTI</h3>
    <p>Enterprise Cyber Threat Intelligence Platform</p>
    <p style="color:#64748B;font-size:12px;">
        Educational Prototype | Demonstration Intelligence Data
    </p>
</div>
""", unsafe_allow_html=True)