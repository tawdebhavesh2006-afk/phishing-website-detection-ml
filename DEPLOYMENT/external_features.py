
import os
import json
import re
import ssl
import time

import dns.resolver
import dns.rdatatype
import dns.rdataclass
import dns.name
import dns.rrset
import dns.rdata
import dns.message
import dns.rcode

import requests
import whois
import urllib3
import certifi

from datetime import datetime, timezone
from dotenv import load_dotenv
from pathlib import Path
from urllib.parse import urlsplit

from url_validation import normalize_url
from pagerank_validation import validate_pagerank_response


# Load API key

load_dotenv(
    dotenv_path=Path(__file__).resolve().parent / ".env"
)


# ==========================================
# 1. SHARED WHOIS LOOKUP
# ==========================================

def get_whois_data(domain):

    if not isinstance(domain, str):

        return None

    domain = domain.strip().lower().rstrip(".")

    if domain != "example.com":

        return None

    try:

        return whois.whois(
            domain,
            command=False,
            quiet=True,
            ignore_socket_errors=False,
            timeout=5
        )

    except Exception:

        return None


# ==========================================
# 2. WHOIS REGISTERED DOMAIN
# ==========================================

def whois_registered_domain(domain, whois_data):

    try:

        if whois_data is None:

            return 1

        hostname = whois_data.domain_name

        if isinstance(hostname, list):

            hostname_list = [
                host.lower().strip()
                for host in hostname
                if isinstance(host, str)
            ]

        elif isinstance(hostname, str):

            hostname_list = [
                hostname.lower().strip()
            ]

        else:

            return 1

        clean_domain = domain.lower().strip()

        for host in hostname_list:

            if (
                clean_domain == host
                or clean_domain.endswith("." + host)
            ):

                return 0

        return 1

    except Exception:

        return 1


# ==========================================
# 3. DOMAIN REGISTRATION LENGTH
# ==========================================

def domain_registration_length(domain, whois_data):

    try:

        if whois_data is None:

            return -1

        expiration_date = whois_data.expiration_date

        if isinstance(expiration_date, list):

            expiration_date = min(expiration_date)

        if expiration_date is None:

            return -1

        if expiration_date.tzinfo is not None:

            expiration_date = expiration_date.astimezone(
                timezone.utc
            ).replace(tzinfo=None)

        today = datetime.now(
            timezone.utc
        ).replace(tzinfo=None)

        return abs((expiration_date - today).days)

    except Exception:

        return -1


# ==========================================
# 4. DOMAIN AGE
# ==========================================

def domain_age(domain, whois_data):

    try:

        if whois_data is None:

            return -1

        creation_date = whois_data.creation_date

        if isinstance(creation_date, list):

            creation_date = min(creation_date)

        if creation_date is None:

            return -1

        if creation_date.tzinfo is not None:

            creation_date = creation_date.astimezone(
                timezone.utc
            ).replace(tzinfo=None)

        today = datetime.now(
            timezone.utc
        ).replace(tzinfo=None)

        age_days = (today - creation_date).days

        return max(age_days, 0)

    except Exception:

        return -1


# ==========================================
# 5. DNS RECORD
# ==========================================


def dns_record(domain):

    try:

        # Validate input type

        if not isinstance(domain, str):
            return -1

        domain = domain.strip().lower().rstrip(".")

        if not domain or len(domain) > 253:
            return -1

        # Accept hostnames only

        if any(char in domain for char in "/:@?#\\"):
            return -1

        if any(
            char.isspace()
            or ord(char) < 32
            or ord(char) == 127
            for char in domain
        ):
            return -1

        # Normalize international domain names

        domain = domain.encode("idna").decode("ascii").lower()

        if len(domain) > 253:
            return -1

        # Validate hostname labels

        labels = domain.split(".")

        if len(labels) < 2:
            return -1

        for label in labels:

            if not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                label
            ):
                return -1

        # Reuse shared URL validation

        normalized_url = normalize_url(
            "https://" + domain
        )

        parsed = urlsplit(normalized_url)

        if (
            parsed.hostname != domain
            or parsed.path != "/"
            or parsed.query
            or parsed.fragment
        ):
            return -1

        # Configure DNS resolver

        resolver = dns.resolver.Resolver()

        resolver.timeout = 2.0
        resolver.lifetime = 5.0

        # Request NS records only

        try:

            nameservers = resolver.resolve(
                domain + ".",
                "NS",
                lifetime=5.0,
                search=False
            )

        except dns.resolver.NoAnswer:

            # Confirmed absence of requested NS records

            return 1

        # Validate DNS answer object

        if not isinstance(
            nameservers,
            dns.resolver.Answer
        ):
            return -1

        # Validate requested record type and class

        if nameservers.rdtype != dns.rdatatype.NS:
            return -1

        if nameservers.rdclass != dns.rdataclass.IN:
            return -1

        # Validate requested domain

        expected_name = dns.name.from_text(
            domain + "."
        )

        if nameservers.qname != expected_name:
            return -1

        # ==========================================
        # ADDITIONAL DNS RESPONSE VALIDATION
        # ==========================================

        response = nameservers.response

        if not isinstance(
            response,
            dns.message.Message
        ):
            return -1

        # Reject unsuccessful DNS response codes

        if response.rcode() != dns.rcode.NOERROR:
            return -1

        # Require exactly one DNS question

        if len(response.question) != 1:
            return -1

        question = response.question[0]

        if not isinstance(
            question,
            dns.rrset.RRset
        ):
            return -1

        # Validate DNS response question domain

        if question.name != expected_name:
            return -1

        # Validate DNS response question type

        if question.rdtype != dns.rdatatype.NS:
            return -1

        # Validate DNS response question class

        if question.rdclass != dns.rdataclass.IN:
            return -1

        # ==========================================
        # VALIDATE DNS RECORD SET
        # ==========================================

        rrset = nameservers.rrset

        if not isinstance(
            rrset,
            dns.rrset.RRset
        ):
            return -1

        if rrset.rdtype != dns.rdatatype.NS:
            return -1

        if rrset.rdclass != dns.rdataclass.IN:
            return -1

        # Validate canonical DNS name

        canonical_name = nameservers.canonical_name

        if not isinstance(
            canonical_name,
            dns.name.Name
        ):
            return -1

        if not canonical_name.is_absolute():
            return -1

        if canonical_name == dns.name.root:
            return -1

        # Validate RRset owner against canonical name

        if rrset.name != canonical_name:
            return -1

        # Reject empty record sets

        if len(rrset) == 0:
            return -1

        # ==========================================
        # VALIDATE INDIVIDUAL NS RECORDS
        # ==========================================

        for record in rrset:

            if not isinstance(
                record,
                dns.rdata.Rdata
            ):
                return -1

            if record.rdtype != dns.rdatatype.NS:
                return -1

            if record.rdclass != dns.rdataclass.IN:
                return -1

            target = getattr(
                record,
                "target",
                None
            )

            if not isinstance(
                target,
                dns.name.Name
            ):
                return -1

            if not target.is_absolute():
                return -1

            if target == dns.name.root:
                return -1

        # Valid NS records confirmed

        return 0

    except Exception:

        # Invalid input, timeout, NXDOMAIN,
        # resolver failure or unexpected error

        return -1

# ==========================================
# 6. PAGE RANK
# ==========================================

def page_rank(domain):

    # ==========================================
    # 1. DOMAIN INPUT VALIDATION
    # ==========================================

    try:

        if not isinstance(domain, str):

            return -1

        domain = domain.strip().lower().rstrip(".")

        if not domain or len(domain) > 253:

            return -1

        if any(char in domain for char in "/:@?#\\"):

            return -1

        if any(
            char.isspace()
            or ord(char) < 32
            or ord(char) == 127
            for char in domain
        ):

            return -1

        domain = domain.encode("idna").decode("ascii").lower()

        if len(domain) > 253:

            return -1

        labels = domain.split(".")

        if len(labels) < 2:

            return -1

        for label in labels:

            if not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                label
            ):

                return -1

        normalized_url = normalize_url(
            "https://" + domain
        )

        parsed = urlsplit(normalized_url)

        if (
            parsed.hostname != domain
            or parsed.path != "/"
            or parsed.query
            or parsed.fragment
        ):

            return -1

    except (ValueError, TypeError, UnicodeError):

        return -1

    # ==========================================
    # 2. API KEY VALIDATION
    # ==========================================

    key = os.getenv("OPR_API_KEY")

    if not key:

        print("OpenPageRank API key not found.")

        return -1

    if any(
        ord(char) < 33 or ord(char) > 126
        for char in key
    ):

        return -1

    # ==========================================
    # 3. FIXED API DESTINATION
    # ==========================================

    api_hostname = "openpagerank.keywordseverywhere.com"

    api_path = "/v1/domains/bulk"

    max_size = 1024 * 1024

    pool = None

    response = None

    deadline = time.monotonic() + 15.0

    try:

        # ==========================================
        # 4. SECURE HTTPS CONNECTION
        # ==========================================

        pool = urllib3.HTTPSConnectionPool(
            host=api_hostname,
            port=443,
            cert_reqs=ssl.CERT_REQUIRED,
            ca_certs=certifi.where(),
            assert_hostname=api_hostname,
            server_hostname=api_hostname,
            timeout=urllib3.Timeout(
                connect=5.0,
                read=5.0,
                total=15.0
            ),
            retries=False,
            maxsize=1
        )

        # Prepare request headers

        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity"
        }

        # Prepare request body

        payload = json.dumps(
            {
                "domains": [domain],
                "include_history": False
            }
        ).encode("utf-8")

        # ==========================================
        # 5. PROTECTED API REQUEST
        # ==========================================

        response = pool.urlopen(
            method="POST",
            url=api_path,
            body=payload,
            headers=headers,
            redirect=False,
            retries=False,
            preload_content=False,
            decode_content=False
        )

        if time.monotonic() >= deadline:

            return -1

        # Reject redirects and unsuccessful responses

        if response.status != 200:

            print(
                "PageRank API HTTP status:",
                response.status
            )

            return -1

        # ==========================================
        # 6. RESPONSE HEADER VALIDATION
        # ==========================================

        encoding = response.headers.get(
            "Content-Encoding",
            "identity"
        ).strip().lower()

        if encoding not in ("", "identity"):

            return -1

        content_type = response.headers.get(
            "Content-Type",
            ""
        )

        media_type = (
            content_type.split(";", 1)[0]
            .strip()
            .lower()
        )

        if media_type != "application/json":

            return -1

        # ==========================================
        # 7. RESPONSE SIZE PROTECTION
        # ==========================================

        content_length = response.headers.get(
            "Content-Length"
        )

        if content_length is not None:

            content_length = content_length.strip()

            if not re.fullmatch(
                r"[0-9]+",
                content_length
            ):

                return -1

            declared_size = int(content_length)

            if declared_size > max_size:

                return -1

        body = bytearray()

        # ==========================================
        # 8. BOUNDED RESPONSE STREAMING
        # ==========================================

        for chunk in response.stream(
            amt=8192,
            decode_content=False
        ):

            if time.monotonic() >= deadline:

                return -1

            if len(body) + len(chunk) > max_size:

                return -1

            body.extend(chunk)

        if time.monotonic() >= deadline:

            return -1

        if not body:

            return -1

        # ==========================================
        # 9. JSON RESPONSE VALIDATION
        # ==========================================

        data = json.loads(body)

        return validate_pagerank_response(
            data,
            domain
        )

    # ==========================================
    # 10. SAFE ERROR HANDLING
    # ==========================================

    except urllib3.exceptions.TimeoutError:

        print("PageRank API request timed out.")

        return -1

    except urllib3.exceptions.HTTPError:

        print("PageRank API connection failed.")

        return -1

    except (
        ValueError,
        TypeError,
        OverflowError,
        OSError,
        RecursionError
    ):

        print("Invalid PageRank API response.")

        return -1

    # ==========================================
    # 11. CONNECTION CLEANUP
    # ==========================================

    finally:

        try:

            if response is not None:

                response.close()

        finally:

            if pool is not None:

                pool.close()
