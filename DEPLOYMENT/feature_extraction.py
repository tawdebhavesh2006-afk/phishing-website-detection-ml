
from urllib.parse import urlparse, unquote, urljoin
import ipaddress
import re
import requests
from bs4 import BeautifulSoup
from url_features import statistical_report
import url_features as urlfe
import external_features as trdfe
from rdap_client import get_rdap_data
from rdap_features import validate_rdap_registration_data
from rdap_registry import get_registered_domain
from pathlib import Path
from secure_requests import secure_get
import urllib3
import tldextract

# Use bundled Public Suffix List without network downloads
offline_tldextract = tldextract.TLDExtract(
    suffix_list_urls=(),
    fallback_to_snapshot=True
)

# =====================================================
# 1. REDIRECT FEATURE EXTRACTION
# =====================================================

def extract_redirect_features(url, response=None):

    features = {
        "nb_redirection": 0,
        "nb_external_redirection": 0
    }

    try:

        # Download securely if no response is provided
        if response is None:
            response = secure_get(url)

        redirect_history = response["history"]

        # Total number of redirects
        features["nb_redirection"] = len(
            redirect_history
        )

        # Count external redirects
        for redirect in redirect_history:

            source_host = urlparse(
                redirect["url"]
            ).hostname

            destination_host = urlparse(
                redirect["redirect_to"]
            ).hostname

            if source_host and destination_host:

                if source_host.lower() != destination_host.lower():

                    features["nb_external_redirection"] += 1

    except (
        ValueError,
        urllib3.exceptions.HTTPError,
        OSError
    ) as error:

        print("Redirect extraction failed:", error)

        return None

    return features

# =====================================================
# 2. HYPERLINK FEATURE EXTRACTION
# =====================================================

def extract_hyperlink_features(url, response=None):

    features = {
        "nb_hyperlinks": 0,
        "ratio_intHyperlinks": 0.0,
        "ratio_extHyperlinks": 0.0
    }

    try:

        # Download securely if no response is provided
        if response is None:
            response = secure_get(url)

        # Check HTTP status
        if not 200 <= response["status_code"] < 300:

            raise ValueError(
                f"Website returned HTTP status "
                f"{response['status_code']}"
            )

        # Parse securely downloaded HTML
        soup = BeautifulSoup(
            response["content"],
            "html.parser"
        )

        hostname = urlparse(url).hostname or ""

        extracted = tldextract.extract(url)

        domain = ".".join(
            part for part in [
                extracted.domain,
                extracted.suffix
            ] if part
        )

        internal_links = 0
        external_links = 0

        # Classification based on original dataset logic
        def count_resource(value):

            nonlocal internal_links, external_links

            is_internal = (
                (bool(hostname) and hostname in value)
                or (bool(domain) and domain in value)
                or value.count(".") == 1
                or not value.startswith("http")
            )

            if is_internal:

                if not value.startswith("http"):
                    internal_links += 1

            else:
                external_links += 1

        # 1. Anchor hyperlinks
        for tag in soup.find_all("a", href=True):
            count_resource(tag["href"])

        # 2. Link and script resources
        for tag in soup.find_all("link", href=True):
            count_resource(tag["href"])

        for tag in soup.find_all("script", src=True):
            count_resource(tag["src"])

        # 3. Media resources
        for tag in soup.find_all(
            ["img", "audio", "embed", "iframe"],
            src=True
        ):
            count_resource(tag["src"])

        # 4. Form actions
        for tag in soup.find_all("form", action=True):
            count_resource(tag["action"])

        # 5. CSS resources
        for tag in soup.find_all(
            "link",
            rel="stylesheet",
            href=True
        ):
            count_resource(tag["href"])

        for tag in soup.find_all(
            "style",
            type="text/css"
        ):

            match = re.search(
                r"@import url\((.*?)\)",
                tag.get_text()
            )

            if match:
                count_resource(match.group(1))

        # 6. Favicon resources
        for head in soup.find_all("head"):

            for tag in soup.find_all("link", href=True):
                count_resource(tag["href"])

            for tag in soup.find_all(
                "link",
                href=True,
                rel=True
            ):

                rel_values = tag.get("rel", [])

                if isinstance(rel_values, str):
                    rel_values = [rel_values]

                if any(
                    value.endswith("icon")
                    for value in rel_values
                ):
                    count_resource(tag["href"])

        # 7. Calculate final hyperlink features
        total_links = internal_links + external_links

        features["nb_hyperlinks"] = total_links

        if total_links > 0:

            features["ratio_intHyperlinks"] = (
                internal_links / total_links
            )

            features["ratio_extHyperlinks"] = (
                external_links / total_links
            )

    except (
        ValueError,
        urllib3.exceptions.HTTPError,
        OSError
    ) as error:

        print("Hyperlink extraction failed:", error)

        return None

    return features

# =====================================================
# 3. MAIN URL FEATURE EXTRACTION
# =====================================================


def extract_basic_features(url):

    # Validate basic input
    if not isinstance(url, str) or not url.strip():
        print("Invalid website URL.")
        return None

    url = url.strip()

    # Add a scheme if the user enters only a domain
    if "://" not in url:
        url = "http://" + url


    # Download website once using secure requests
    try:

        shared_response = secure_get(url)

        # Validate response structure
        if not isinstance(shared_response, dict):

            raise ValueError(
                "Invalid website response structure."
            )

        # Validate HTTP status type
        status_code = shared_response.get("status_code")

        if type(status_code) is not int:

            raise ValueError(
                "Invalid website HTTP status."
            )

        # Reject unsuccessful HTTP responses
        if not 200 <= status_code < 300:

            raise ValueError(
                f"Website returned HTTP status "
                f"{status_code}"
            )

        # Reject HTTP responses without usable content
        if status_code in (204, 205):

            raise ValueError(
                "Website returned a no-content response."
            )

        # Validate response content type
        content = shared_response.get("content")

        if type(content) is not bytes:

            raise ValueError(
                "Invalid website response content type."
            )

        # Reject empty website responses
        if not content:

            raise ValueError(
                "Website returned empty content."
            )

        # Reject whitespace-only website responses
        if not content.strip():

            raise ValueError(
                "Website returned whitespace-only content."
            )

    except (
        ValueError,
        urllib3.exceptions.HTTPError,
        OSError
    ) as error:

        print("Website download failed:", error)

        return None

    parsed_url = urlparse(url)

    hostname = parsed_url.hostname or ""


    # Prepare path for dataset compatibility
    path = parsed_url.path or ""

    if path:
        if parsed_url.query:
            path += "?" + parsed_url.query

        if parsed_url.fragment:
            path += "#" + parsed_url.fragment

    features = {}
    # 1. URL length
    features["length_url"] = len(url)

    # 2. Hostname length
    features["length_hostname"] = len(hostname)

    # 3. Ratio of digits in hostname
    if len(hostname) == 0:
        features["ratio_digits_host"] = 0.0
    else:
        digit_count = len(re.sub(r"[^0-9]", "", hostname))
        features["ratio_digits_host"] = digit_count / len(hostname)

    # 4. Ratio of digits in complete URL
    if len(url) == 0:
        features["ratio_digits_url"] = 0.0
    else:
        digit_count_url = len(re.sub(r"[^0-9]", "", url))
        features["ratio_digits_url"] = digit_count_url / len(url)

    # 5. Port feature
    try:
        features["port"] = int(parsed_url.port is not None)
    except ValueError:
        features["port"] = 0

    # 6. IP address feature
    try:
        ipaddress.ip_address(hostname)
        features["ip"] = 1
    except ValueError:
        features["ip"] = 0

    # 7-23. Special character and URL pattern features
    features["nb_dots"] = url.count(".")
    features["nb_hyphens"] = url.count("-")
    features["nb_at"] = url.count("@")
    features["nb_qm"] = url.count("?")
    features["nb_and"] = url.count("&")
    features["nb_eq"] = url.count("=")
    features["nb_underscore"] = url.count("_")
    features["nb_tilde"] = int("~" in url)
    features["nb_percent"] = url.count("%")
    features["nb_slash"] = url.count("/")
    features["nb_star"] = url.count("*")
    features["nb_colon"] = url.count(":")
    features["nb_comma"] = url.count(",")
    features["nb_semicolumn"] = url.count(";")
    features["nb_dollar"] = url.count("$")
    features["nb_space"] = unquote(url).count(" ")

    # 24. Double slash feature
    slash_positions = [
        match.start()
        for match in re.finditer(r"//", url)
    ]

    features["nb_dslash"] = int(
        bool(slash_positions)
        and slash_positions[-1] > 6
    )
    # 25. HTTP in path feature
    features["http_in_path"] = path.count("http")

    # 26. HTTPS token feature
    features["https_token"] = int(
        parsed_url.scheme.lower() != "https"
    )

   
    # 28. Punycode feature
    features["punycode"] = int(
        "xn--" in hostname.lower()
    )

    # 29. TLD in path
    parsed_domain = tldextract.extract(url)
    tld = parsed_domain.suffix

    features["tld_in_path"] = int(
        bool(tld) and tld in path.lower()
    )

    # 30. TLD in subdomain
    features["tld_in_subdomain"] = int(
        bool(tld) and tld in parsed_domain.subdomain
    )

    # 31. Abnormal subdomain
    hostname_parts = hostname.lower().split(".")

    features["abnormal_subdomain"] = int(
        bool(
            re.search(
                r"(http[s]?://(w[w]?|\d))([w]?(\d|-))",
                url
            )
        )
    )
    # 32. Number of subdomains
    dot_count = url.count(".")

    if dot_count == 1:
        features["nb_subdomains"] = 1

    elif dot_count == 2:
        features["nb_subdomains"] = 2

    else:
        features["nb_subdomains"] = 3

    # 33. Prefix or suffix hyphen
    features["prefix_suffix"] = int(
        bool(
            re.findall(r"https?://[^\-]+-[^\-]+/", url)
        )
    )

    # 34. Random domain (heuristic approximation)
    domain_name = (
        hostname_parts[-2]
        if len(hostname_parts) >= 2
        else hostname
    )

   
   # 35. URL shortening service
    shortening_pattern = (
        r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|"
        r"ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|"
        r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|"
        r"twit\.ac|su\.pr|twurl\.nl|snipurl\.com|"
        r"short\.to|BudURL\.com|ping\.fm|post\.ly|"
        r"Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|"
        r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|"
        r"om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|"
        r"db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|"
        r"cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|"
        r"q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|"
        r"u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|"
        r"yourls\.org|x\.co|prettylinkpro\.com|"
        r"scrnch\.me|filoops\.info|vzturl\.com|"
        r"qr\.net|1url\.com|tweez\.me|v\.gd|"
        r"tr\.im|link\.zip\.net"
    )

    features["shortening_service"] = int(
        bool(re.search(shortening_pattern, url))
    )

    # 36. Path extension
    features["path_extension"] = int(
        path.endswith(".txt")
    )

    # 37. Raw URL words
    extracted_domain = tldextract.extract(url)

    word_pattern = r"[-./?=@&%:_]"

    domain_words = re.split(
        word_pattern,
        extracted_domain.domain.lower()
    )

    subdomain_words = re.split(
        word_pattern,
        extracted_domain.subdomain.lower()
    )

    raw_path_words = re.split(
        word_pattern,
        path.lower()
    )

    raw_words = list(
        filter(
            None,
            domain_words + raw_path_words + subdomain_words
        )
    )

    features["length_words_raw"] = len(raw_words)

    # COM count based on raw words
    features["nb_com"] = sum(
        1 for word in raw_words
        if "com" in word
    )

    # WWW count based on raw words
    features["nb_www"] = sum(
        1 for word in raw_words
        if "www" in word
    )

    # 38. Character repetition
    repeat_count = 0

    for word in raw_words:

        for repeat_length in [2, 3, 4, 5]:

            for i in range(len(word) - repeat_length + 1):

                sub_word = word[i:i + repeat_length]

                if all(ch == sub_word[0] for ch in sub_word):
                    repeat_count += 1

    features["char_repeat"] = repeat_count

    # 39. Shortest raw word
    features["shortest_words_raw"] = (
        min(map(len, raw_words)) if raw_words else 0
    )

    # 40. Shortest hostname word
    host_words = list(
        filter(None, domain_words + subdomain_words)
    )

    features["shortest_word_host"] = (
        min(map(len, host_words)) if host_words else 0
    )
   # 41. Shortest path word
    path_words = list(
        filter(None, raw_path_words)
    )

    features["shortest_word_path"] = (
        min(map(len, path_words)) if path_words else 0
    )

    # 42. Longest raw word
    features["longest_words_raw"] = (
        max(map(len, raw_words)) if raw_words else 0
    )

    # 43. Longest hostname word
    features["longest_word_host"] = (
        max(map(len, host_words)) if host_words else 0
    )

    # 44. Longest path word
    features["longest_word_path"] = (
        max(map(len, path_words)) if path_words else 0
    )

    # 45. Average raw word length
    features["avg_words_raw"] = (
        sum(map(len, raw_words)) / len(raw_words)
        if raw_words else 0
    )

    # 46. Average hostname word length
    features["avg_word_host"] = (
        sum(map(len, host_words)) / len(host_words)
        if host_words else 0
    )

    # 47. Average path word length
    features["avg_word_path"] = (
        sum(map(len, path_words)) / len(path_words)
        if path_words else 0
    )

    # 48. Phishing hints
    phishing_words = [
        "wp", "login", "includes", "admin",
        "content", "site", "images", "js",
        "alibaba", "css", "myaccount", "dropbox",
        "themes", "plugins", "signin", "view"
    ]

    features["phish_hints"] = sum(
        url.lower().count(word)
        for word in phishing_words
    )
   # Brand detection (heuristic list)
    brands = [
        "google", "paypal", "amazon", "facebook",
        "apple", "microsoft", "netflix", "instagram",
        "linkedin", "twitter", "outlook"
    ]

    domain_name = hostname.lower()
    path_lower = path.lower()

    # 49. Domain in brand
    features["domain_in_brand"] = int(
        extracted_domain.domain in brands
    )
   # 50. Brand in subdomain
    subdomain_part = extracted_domain.subdomain

    features["brand_in_subdomain"] = int(
        any(
            "." + brand + "." in subdomain_part
            and brand not in extracted_domain.domain
            for brand in brands
        )
    )

   # 51. Brand in path
    features["brand_in_path"] = int(
        any(
            "." + brand + "." in path
            and brand not in extracted_domain.domain
            for brand in brands
        )
    )

   # 52. Suspicious TLD
    suspicious_tlds = [
        "fit", "tk", "gp", "ga", "work", "ml",
        "date", "wang", "men", "icu", "online",
        "click", "country", "stream", "download",
        "xin", "racing", "jetzt", "ren", "mom",
        "party", "review", "trade", "accountants",
        "science", "work", "ninja", "xyz", "faith",
        "zip", "cricket", "win", "accountant",
        "realtor", "top", "christmas", "gdn",
        "link", "asia", "club", "la", "ae",
        "exposed", "pe", "go.id", "rs",
        "k12.pa.us", "or.kr", "ce.ke", "audio",
        "gob.pe", "gov.az", "website", "bj",
        "mx", "media", "sa.gov.au"
    ]

    current_tld = extracted_domain.suffix

    features["suspecious_tld"] = int(
        current_tld in suspicious_tlds
    )

    # Reuse the verified connected IP address
    features["statistical_report"] = statistical_report(
        url,
        shared_response.get("connected_ip")
    )
    # Extract redirect features
    redirect_features = extract_redirect_features(
        url,
        shared_response
    )

    if redirect_features is None:
        return None

    features.update(redirect_features)

    # Extract hyperlink features
    hyperlink_features = extract_hyperlink_features(
        url,
        shared_response
    )

    if hyperlink_features is None:
        return None

    features.update(hyperlink_features)

    # Extract additional webpage features
    page_features = extract_page_features(
        url,
        shared_response
    )

    if page_features is None:
        return None

    features.update(page_features)

    # Extract media and anchor features
    media_anchor_features = extract_media_anchor_features(
        url,
        shared_response
    )

    if media_anchor_features is None:
        return None

    features.update(media_anchor_features)

    # Extract interaction features
    interaction_features = extract_interaction_features(
        url,
        shared_response
    )

    if interaction_features is None:
        return None

    features.update(interaction_features)

    # Extract domain content features
    domain_content_features = extract_domain_content_features(
        url,
        shared_response
    )

    if domain_content_features is None:
        return None

    features.update(domain_content_features)

    # Extract external domain features


    # ==========================================
    # EXTERNAL DOMAIN FEATURES
    # ==========================================

    # 1. Identify the registered domain

    registered_domain = get_registered_domain(
        hostname
    )

    if registered_domain is None:

        print("Unable to identify registered domain.")

        return None

    # 2. Perform one shared protected RDAP lookup

    shared_rdap_data = get_rdap_data(hostname)

    # 3. Validate registration information

    if not validate_rdap_registration_data(
        shared_rdap_data,
        registered_domain
    ):

        print("Invalid or incomplete RDAP registration data.")

        return None

    # 4. Calculate registered domain feature

    registered_value = trdfe.whois_registered_domain(
        registered_domain,
        shared_rdap_data
    )

    # 5. Calculate domain registration length

    registration_length = trdfe.domain_registration_length(
        hostname,
        shared_rdap_data
    )

    # 6. Calculate domain age

    age = trdfe.domain_age(
        hostname,
        shared_rdap_data
    )

    # 7. Validate registered domain feature

    if (
        type(registered_value) is not int
        or registered_value != 0
    ):

        print("Invalid registered domain feature.")

        return None

    # 8. Validate registration length

    if (
        type(registration_length) is not int
        or registration_length < 0
    ):

        print("Invalid domain registration length.")

        return None

    # 9. Validate domain age

    if (
        type(age) is not int
        or age < 0
    ):

        print("Invalid domain age.")

        return None

    # 10. Store validated RDAP features

    features["whois_registered_domain"] = (
        registered_value
    )

    features["domain_registration_length"] = (
        registration_length
    )

    features["domain_age"] = age

    # 11. DNS record

    dns_value = trdfe.dns_record(hostname)

    if (
        type(dns_value) is not int
        or dns_value not in (0, 1)
    ):

        print("Invalid or unavailable DNS information.")

        return None

    features["dns_record"] = dns_value

    # 12. PageRank

    pagerank_value = trdfe.page_rank(hostname)

    if (
        type(pagerank_value) is not int
        or not 0 <= pagerank_value <= 10
    ):

        print("Invalid or unavailable PageRank information.")

        return None

    features["page_rank"] = pagerank_value

    return features
# =====================================================
# 5. MEDIA AND ANCHOR FEATURE EXTRACTION
# =====================================================


def extract_page_features(url, response=None):

    features = {
        "nb_extCSS": 0,
        "login_form": 0,
        "external_favicon": 0,
        "iframe": 0
    }

    try:

        # Download securely if no response is provided
        if response is None:
            response = secure_get(url)

        # Check HTTP status
        if not 200 <= response["status_code"] < 300:

            raise ValueError(
                f"Website returned HTTP status "
                f"{response['status_code']}"
            )

        # Parse securely downloaded HTML
        soup = BeautifulSoup(
            response["content"],
            "html.parser"
        )

        hostname = urlparse(url).hostname or ""

        extracted = tldextract.extract(url)

        domain = ".".join(
            part for part in [
                extracted.domain,
                extracted.suffix
            ] if part
        )

        # Common resource classification
        def is_internal(value):

            return (
                (bool(hostname) and hostname in value)
                or (bool(domain) and domain in value)
                or value.count(".") == 1
                or not value.startswith("http")
            )

        # 1. Number of external CSS files
        for link in soup.find_all(
            "link",
            rel="stylesheet",
            href=True
        ):

            if not is_internal(link["href"]):
                features["nb_extCSS"] += 1

        # External CSS imports
        for style in soup.find_all(
            "style",
            type="text/css"
        ):

            match = re.search(
                r"@import url\((.*?)\)",
                style.get_text()
            )

            if match:

                css = match.group(1)

                if not is_internal(css):
                    features["nb_extCSS"] += 1

        # 2. Login form
        php_pattern = re.compile(
            r"([a-zA-Z0-9_])+.php"
        )

        null_formats = [
            "", "#", "#nothing",
            "#doesnotexist", "#null",
            "#void", "#whatever",
            "#content", "javascript::void(0)",
            "javascript::void(0);",
            "javascript::;", "javascript",
            "about:blank"
        ]

        for form in soup.find_all(
            "form",
            action=True
        ):

            action = form["action"]

            if not is_internal(action):
                features["login_form"] = 1
                break

            if not action.startswith("http"):

                if not action.startswith("/"):
                    form_value = hostname + "/" + action

                elif action in null_formats:
                    features["login_form"] = 1
                    break

                else:
                    form_value = hostname + action

                if php_pattern.match(form_value):
                    features["login_form"] = 1
                    break

        # 3. External favicon
        if soup.find("head"):

            for link in soup.find_all(
                "link",
                href=True
            ):

                if not is_internal(link["href"]):
                    features["external_favicon"] = 1
                    break

        # 4. Invisible iframe
        for iframe in soup.find_all("iframe"):

            width = iframe.get("width")
            height = iframe.get("height")

            frameborder = iframe.get("frameborder")
            border = iframe.get("border")
            style = iframe.get("style")

            if width == "0" and height == "0":

                if (
                    frameborder == "0"
                    or border == "0"
                    or style == "border:none;"
                ):

                    features["iframe"] = 1
                    break

    except (
        ValueError,
        urllib3.exceptions.HTTPError,
        OSError
    ) as error:

        print("Page feature extraction failed:", error)
        return None

    return features


def extract_media_anchor_features(url, response=None):

    features = {
        "links_in_tags": 0,
        "ratio_intMedia": 0,
        "ratio_extMedia": 0,
        "safe_anchor": 0
    }

    try:

        # Download securely if no response is provided
        if response is None:
            response = secure_get(url)

        # Check HTTP status
        if not 200 <= response["status_code"] < 300:

            raise ValueError(
                f"Website returned HTTP status "
                f"{response['status_code']}"
            )

        # Parse securely downloaded HTML
        soup = BeautifulSoup(
            response["content"],
            "html.parser"
        )

        hostname = urlparse(url).hostname or ""
        domain = tldextract.extract(url).domain

        # Internal resource classification
        def is_internal(value):

            return (
                hostname in value
                or domain in value
                or value.count(".") == 1
                or not value.startswith("http")
            )

        # 1. Internal links in link and script tags
        internal_links = 0
        external_links = 0

        link_elements = (
            soup.find_all("link", href=True)
            + soup.find_all("script", src=True)
        )

        for element in link_elements:

            value = element.get("href") or element.get("src") or ""

            if is_internal(value):

                if not value.startswith("http"):
                    internal_links += 1

            else:
                external_links += 1

        total_links = internal_links + external_links

        if total_links > 0:

            features["links_in_tags"] = (
                internal_links / total_links
            ) * 100

        # 2. Internal and external media
        internal_media = 0
        external_media = 0

        media_elements = soup.find_all(
            ["img", "audio", "embed", "iframe"],
            src=True
        )

        for element in media_elements:

            value = element["src"]

            if is_internal(value):

                if not value.startswith("http"):
                    internal_media += 1

            else:
                external_media += 1

        total_media = internal_media + external_media

        if total_media > 0:

            features["ratio_intMedia"] = (
                internal_media / total_media
            ) * 100

            features["ratio_extMedia"] = (
                external_media / total_media
            ) * 100

        # 3. Unsafe anchor percentage
        safe_count = 0
        unsafe_count = 0

        for anchor in soup.find_all("a", href=True):

            value = anchor["href"]

            if is_internal(value):

                if (
                    "#" in value
                    or "javascript" in value.lower()
                    or "mailto" in value.lower()
                ):
                    unsafe_count += 1

            else:
                safe_count += 1

        total_anchors = safe_count + unsafe_count

        if total_anchors > 0:

            features["safe_anchor"] = (
                unsafe_count / total_anchors
            ) * 100

    except (
        ValueError,
        urllib3.exceptions.HTTPError,
        OSError
    ) as error:

        print("Media and anchor extraction failed:", error)

        return None

    return features





def extract_interaction_features(url, response=None):

    features = {
        "popup_window": 0,
        "onmouseover": 0,
        "right_clic": 0,
        "empty_title": 0
    }

    try:

        # Download securely if no response is provided
        if response is None:
            response = secure_get(url)

        # Check HTTP status
        if not 200 <= response["status_code"] < 300:

            raise ValueError(
                f"Website returned HTTP status "
                f"{response['status_code']}"
            )

        # Parse securely downloaded HTML
        soup = BeautifulSoup(
            response["content"],
            "html.parser"
        )

        # Decode original HTML source
        page_source = response["content"].decode(
            soup.original_encoding or "utf-8",
            errors="replace"
        )

        # 1. Popup window detection
        if "prompt(" in page_source.lower():

            features["popup_window"] = 1

        # 2. Onmouseover detection
        if 'onmouseover="window.status=' in page_source.lower().replace(" ", ""):

            features["onmouseover"] = 1

        # 3. Right-click detection
        if re.findall(
            r"event.button ?== ?2",
            page_source
        ):

            features["right_clic"] = 1

        # 4. Empty title detection
        title = soup.title.string if soup.title else None

        if not title:

            features["empty_title"] = 1

    except (
        ValueError,
        urllib3.exceptions.HTTPError,
        OSError,
        LookupError
    ) as error:

        print("Interaction feature extraction failed:", error)

        return None

    return features


def extract_domain_content_features(url, response=None):

    features = {
        "domain_in_title": 0,
        "domain_with_copyright": 0
    }

    try:

        # Download securely if no response is provided
        if response is None:
            response = secure_get(url)

        # Check HTTP status
        if not 200 <= response["status_code"] < 300:

            raise ValueError(
                f"Website returned HTTP status "
                f"{response['status_code']}"
            )

        # Parse securely downloaded HTML
        soup = BeautifulSoup(
            response["content"],
            "html.parser"
        )

        # Get final URL after redirects
        page_url = response["url"]

        hostname = urlparse(page_url).hostname or ""

        # Get the main domain name
        domain_parts = hostname.lower().split(".")

        if len(domain_parts) >= 2:

            domain_name = domain_parts[-2]

        else:

            domain_name = hostname.lower()

        # 1. Domain in title
        title = soup.find("title")

        title_text = (
            title.get_text(strip=True).lower()
            if title else ""
        )

        if domain_name and domain_name in title_text:

            features["domain_in_title"] = 0

        else:

            features["domain_in_title"] = 1

        # 2. Domain in copyright information
        page_text = soup.get_text()

        # Unicode copyright, trademark and registered symbols
        match = re.search(
            r"[\u00A9\u2122\u00AE]",
            page_text
        )

        if match:

            copyright_text = page_text[
                max(0, match.start() - 50):
                match.start() + 50
            ]

            if domain_name.lower() in copyright_text.lower():

                features["domain_with_copyright"] = 0

            else:

                features["domain_with_copyright"] = 1

        else:

            features["domain_with_copyright"] = 0

    except (
        ValueError,
        urllib3.exceptions.HTTPError,
        OSError
    ) as error:

        print(
            "Domain content feature extraction failed:",
            error
        )

        return None

    return features
