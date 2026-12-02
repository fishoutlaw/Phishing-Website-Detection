"""
Threat model: which of the 16 model features can a phishing attacker change, and at what cost?

The original dataset (DataFiles/5.urldata.csv) has 16 input features (the "Domain" column is
dropped before training, exactly as in the original notebook).

We group them by how easily the attacker can change them:

  Tier 1 - URL string (free):   the attacker chooses the URL of their own phishing page.
  Tier 2 - Page content (cheap): the attacker writes the HTML/JS of their own page.
  Tier 3 - Domain reputation (expensive / slow): needs an old, popular, registered domain.

Attacks in this extension only ever modify Tier 1 (and optionally Tier 2) features.
Tier 3 features are never touched.
"""

# Tier 1: features computed only from the URL string (URLFeatureExtraction.py, functions 2-9)
URL_FEATURES = [
    "Have_IP",        # use a domain name instead of a raw IP   -> cost: register any domain
    "Have_At",        # remove / add '@' in the URL             -> free
    "URL_Length",     # make the URL shorter / longer than 54   -> free (add or remove path text)
    "URL_Depth",      # number of '/'-separated path segments   -> free (choose the path)
    "Redirection",    # '//' inside the path                    -> free
    "https_Domain",   # 'https' token inside the domain name    -> free (choose the domain name)
    "TinyURL",        # use / avoid a URL shortener             -> free
    "Prefix/Suffix",  # '-' in the domain name                  -> free (choose the domain name)
]

# Tier 2: features computed from the page's HTML/JS response (functions 15-18)
HTML_FEATURES = [
    "iFrame",
    "Mouse_Over",
    "Right_Click",
    "Web_Forwards",
]

# Tier 3: features computed from WHOIS / traffic rank (functions 11-14) -> NOT attackable here
DOMAIN_FEATURES = [
    "DNS_Record",
    "Web_Traffic",
    "Domain_Age",
    "Domain_End",
]

# Values the attacker may set each attackable feature to.
# All are binary except URL_Depth (an integer path depth; we allow 0..10).
FEATURE_VALUES = {f: [0, 1] for f in URL_FEATURES + HTML_FEATURES}
FEATURE_VALUES["URL_Depth"] = list(range(0, 11))

# Attacker scenarios evaluated in the experiment
SCENARIOS = {
    "URL only (Tier 1)": URL_FEATURES,
    "URL + HTML (Tier 1+2)": URL_FEATURES + HTML_FEATURES,
}
