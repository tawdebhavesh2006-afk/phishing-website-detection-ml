
from datetime import datetime, timezone
from types import SimpleNamespace


def parse_rdap_date(value):

    if not isinstance(value, str):
        return None

    try:

        parsed_date = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed_date.tzinfo is None:
            return None

        return parsed_date.astimezone(timezone.utc)

    except (ValueError, TypeError, OverflowError):

        return None


def parse_rdap_data(data, expected_domain):

    if not isinstance(data, dict):
        return None

    if not isinstance(expected_domain, str):
        return None

    if data.get("objectClassName") != "domain":
        return None

    domain_name = data.get("ldhName")

    if not isinstance(domain_name, str):
        return None

    domain_name = domain_name.lower().strip().rstrip(".")

    expected_domain = (
        expected_domain.lower().strip().rstrip(".")
    )

    if not domain_name or domain_name != expected_domain:
        return None

    creation_dates = []
    expiration_dates = []

    events = data.get("events", [])

    if not isinstance(events, list):
        return None

    for event in events:

        if not isinstance(event, dict):
            continue

        action = event.get("eventAction")

        event_date = parse_rdap_date(
            event.get("eventDate")
        )

        if event_date is None:
            continue

        if action == "registration":

            creation_dates.append(event_date)

        elif action == "expiration":

            expiration_dates.append(event_date)

    creation_date = (
        min(creation_dates)
        if creation_dates
        else None
    )

    expiration_date = (
        min(expiration_dates)
        if expiration_dates
        else None
    )

    return SimpleNamespace(
        domain_name=domain_name,
        creation_date=creation_date,
        expiration_date=expiration_date
    )
def validate_rdap_registration_data(
    rdap_data,
    expected_domain
):

    try:

        # 1. Validate RDAP information

        if rdap_data is None:
            return False

        # 2. Validate expected domain

        if not isinstance(expected_domain, str):
            return False

        expected_domain = (
            expected_domain.strip()
            .lower()
            .rstrip(".")
        )

        if not expected_domain:
            return False

        # 3. Validate returned domain

        domain_name = getattr(
            rdap_data,
            "domain_name",
            None
        )

        if not isinstance(domain_name, str):
            return False

        domain_name = (
            domain_name.strip()
            .lower()
            .rstrip(".")
        )

        if not domain_name:
            return False

        if domain_name != expected_domain:
            return False

        # 4. Extract registration dates

        creation_date = getattr(
            rdap_data,
            "creation_date",
            None
        )

        expiration_date = getattr(
            rdap_data,
            "expiration_date",
            None
        )

        # 5. Validate date types

        if not isinstance(
            creation_date,
            datetime
        ):
            return False

        if not isinstance(
            expiration_date,
            datetime
        ):
            return False

        # 6. Require timezone information

        if creation_date.tzinfo is None:
            return False

        if expiration_date.tzinfo is None:
            return False

        if creation_date.utcoffset() is None:
            return False

        if expiration_date.utcoffset() is None:
            return False

        # 7. Normalize dates to UTC

        creation_date = creation_date.astimezone(
            timezone.utc
        )

        expiration_date = expiration_date.astimezone(
            timezone.utc
        )

        current_time = datetime.now(
            timezone.utc
        )

        # 8. Reject future creation dates

        if creation_date > current_time:
            return False

        # 9. Reject inconsistent registration dates

        if expiration_date < creation_date:
            return False

        # 10. Registration information is valid

        return True

    except (
        ValueError,
        TypeError,
        AttributeError,
        OverflowError,
        OSError
    ):

        return False