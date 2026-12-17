
import json
import urllib3

from secure_requests import secure_get_once

from rdap_features import parse_rdap_data

from rdap_registry import (
    get_registered_domain,
    get_rdap_endpoint
)

from rdap_authorization import (
    is_authorized_rdap_endpoint
)


def get_rdap_data(domain):

    # Validate input type

    if not isinstance(domain, str):

        return None

    try:

        # Extract the registered domain

        registered_domain = get_registered_domain(
            domain
        )

        if registered_domain is None:

            return None

        # Generate the RDAP registry endpoint

        rdap_url = get_rdap_endpoint(
            registered_domain
        )

        if rdap_url is None:

            return None

        # Verify trusted endpoint authorization

        if not is_authorized_rdap_endpoint(
            rdap_url
        ):

            return None

        # Make a protected RDAP request

        response = secure_get_once(
            rdap_url,
            response_mode="rdap"
        )

        # Convert response into JSON

        data = json.loads(
            response["content"]
        )

        # Convert JSON into feature-compatible data

        rdap_data = parse_rdap_data(
            data,
            registered_domain
        )

        return rdap_data

    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        RecursionError,
        urllib3.exceptions.HTTPError
    ):

        return None
