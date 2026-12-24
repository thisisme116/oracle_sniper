
"""
OCI Always Free A1 Sniper
Conservative continuous capacity monitoring.

- Tries 2 OCPU / 12 GB first.
- Tries 1 OCPU / 6 GB second.
- Waits 10 minutes after each capacity failure.
- Retries temporary read API errors with backoff.
- Avoids blindly repeating uncertain launch requests.
- Detects existing instances.
- Emails successful instance details.
- Designed for GitHub Actions scheduled execution.
"""

import os
import re
import sys
import time
import smtplib

from email.message import EmailMessage

import oci

from requests.exceptions import ConnectionError, Timeout


# ============================================================
# CONFIGURATION
# ============================================================

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"

def env(name, default=""):
    return os.environ.get(name, default).strip()


TENANCY = env("OCI_TENANCY_OCID")

OCI_CONFIG = {
    "user": env("OCI_USER_OCID"),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT"),
    "key_content": env("OCI_PRIVATE_KEY"),
    "region": env("OCI_REGION", "ap-mumbai-1"),
}

PASSPHRASE = env("OCI_KEY_PASSPHRASE")

if PASSPHRASE:
    OCI_CONFIG["pass_phrase"] = PASSPHRASE


COMPARTMENT = env("OCI_COMPARTMENT_OCID") or TENANCY

SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY")

SUBNET_OCID = env("OCI_SUBNET_OCID")
IMAGE_OCID = env("OCI_IMAGE_OCID")
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")

SHAPE = env("SHAPE", "VM.Standard.A1.Flex")

SHAPE_CONFIGS_RAW = env(
    "SHAPE_CONFIGS", "2:12,1:6"
)

BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))

DISPLAY_NAME = env(
    "DISPLAY_NAME", "free-arm-server"
)

OS_NAME = env("OS_NAME", "Canonical Ubuntu")
OS_VERSION = env("OS_VERSION", "24.04")

# Maximum runtime per GitHub execution.
RUN_MINUTES = float(env("RUN_MINUTES", "320"))

# Wait after EVERY capacity failure.
CAPACITY_WAIT_SECONDS = int(
    env("CAPACITY_WAIT_SECONDS", "600")
)

# Safe read API retry configuration.
API_MAX_RETRIES = 5
API_INITIAL_BACKOFF = 5
API_MAX_BACKOFF = 60

INSTANCE_WAIT_SECONDS = 600

SMTP_HOST = env("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(env("SMTP_PORT", "465"))

SMTP_USER = env("SMTP_USER")
SMTP_PASS = env("SMTP_PASS")
EMAIL_TO = env("EMAIL_TO", SMTP_USER)

NO_RETRY = oci.retry.NoneRetryStrategy()


# ============================================================
# VALIDATION
# ============================================================

def fail(message):
    print(f"ERROR: {message}", flush=True)
    sys.exit(1)


for field in (
    "user",
    "tenancy",
    "fingerprint",
    "key_content"
):
    if not OCI_CONFIG[field]:
        fail("Missing OCI configuration: " + field)


if not COMPARTMENT:
    fail("Missing OCI compartment.")

if (
    not SSH_PUBLIC_KEY.startswith(("ssh-", "ecdsa-"))
    or "PRIVATE KEY" in SSH_PUBLIC_KEY
):
    fail("SSH_PUBLIC_KEY must contain your public key.")

if RUN_MINUTES <= 0 or CAPACITY_WAIT_SECONDS <= 0:
    fail("Runtime and capacity wait must be positive.")


def parse_shapes(raw):

    result = []

    try:
        for item in raw.split(","):

            if not item.strip():
                continue

            cpu, memory = item.strip().split(":")

            result.append((float(cpu), float(memory)))

    except ValueError:
        fail("SHAPE_CONFIGS must look like 2:12,1:6")

    if not result:
        fail("No valid shape configurations.")

    return result


IS_FLEX = SHAPE.endswith(".Flex")

SHAPE_CONFIGS = (
    parse_shapes(SHAPE_CONFIGS_RAW)
    if IS_FLEX else [(0, 0)]
)


# ============================================================
# SAFE LOGGING
# ============================================================

_REDACT_PATTERNS = [
    (
        re.compile(r"ocid1\.[A-Za-z0-9._-]+"),
        "ocid1.***"
    ),
    (
        re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
        "x.x.x.x"
    ),
    (
        re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),
        "***@***"
    ),
    (
        re.compile(r"https?://\S+"),
        "[url]"
    ),
    (
        re.compile(
            r"-----BEGIN[\s\S]*?-----END[^-]*-----"
        ),
        "[private key]"
    ),
]


def redact(value):

    value = str(value)

    for pattern, replacement in _REDACT_PATTERNS:
        value = pattern.sub(replacement, value)

    return value


def log(message):

    print(
        f"[{time.strftime('%H:%M:%S')}] "
        f"{redact(message)}",
        flush=True
    )


def mask(value):

    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def set_github_output(key, value):

    path = os.environ.get("GITHUB_OUTPUT")

    if path:
        with open(path, "a", encoding="utf-8") as file:
            file.write(f"{key}={value}\n")


def mark_done():
    set_github_output("done", "true")


# ============================================================
# API RETRY
# Only for safe read operations.
# Never automatically retry launch_instance.
# ============================================================

def is_temporary_error(error):

    if isinstance(error, (ConnectionError, Timeout)):
        return True

    if isinstance(error, oci.exceptions.ServiceError):
        return error.status == 429 or error.status >= 500

    return False


def retry_read(operation, description):

    delay = API_INITIAL_BACKOFF

    for attempt in range(1, API_MAX_RETRIES + 1):

        try:
            return operation()

        except Exception as error:

            if not is_temporary_error(error):
                raise

            if attempt == API_MAX_RETRIES:
                raise

            log(
                f"{description}: temporary error. "
                f"Retry {attempt}/{API_MAX_RETRIES} "
                f"in {delay} seconds."
            )

            time.sleep(delay)
            delay = min(delay * 2, API_MAX_BACKOFF)


# ============================================================
# EMAIL
# ============================================================

def send_email(subject, body):

    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        log("Email not configured. Skipping notification.")
        return

    message = EmailMessage()

    message["Subject"] = subject
    message["From"] = SMTP_USER
    message["To"] = EMAIL_TO

    message.set_content(body)

    try:

        if SMTP_PORT == 465:

            with smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                timeout=30
            ) as server:

                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(message)

        else:

            with smtplib.SMTP(
                SMTP_HOST,
                SMTP_PORT,
                timeout=30
            ) as server:

                server.starttls()
                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(message)

        log("Email sent successfully.")

    except Exception as error:

        log(f"Email failed: {type(error).__name__}")


# ============================================================
# OCI HELPERS
# ============================================================

def is_capacity_error(error):

    text = (
        str(error.code) + " " + str(error.message)
    ).lower()

    return (
        "capacity" in text
        or error.code in (
            "OutOfHostCapacity",
            "OutOfCapacity"
        )
    )


def find_existing_instance(compute):

    instances = retry_read(

        lambda: oci.pagination.list_call_get_all_results(
            compute.list_instances,
            compartment_id=COMPARTMENT,
            display_name=DISPLAY_NAME
        ).data,

        "Checking existing instances"
    )

    for instance in instances:

        if instance.lifecycle_state not in (
            "TERMINATED",
            "TERMINATING"
        ):
            return instance

    return None


def pick_availability_domain(identity):

    if AVAILABILITY_DOMAIN:
        return AVAILABILITY_DOMAIN

    ads = retry_read(

        lambda: identity.list_availability_domains(
            compartment_id=TENANCY
        ).data,

        "Finding availability domain"
    )

    if not ads:
        fail("No availability domains found.")

    mask(ads[0].name)

    return ads[0].name


def has_internet_route(network, route_table_id):

    table = retry_read(

        lambda: network.get_route_table(
            route_table_id
        ).data,

        "Checking internet route"
    )

    rules = table.route_rules or []

    return any(

        rule.network_entity_id
        and rule.network_entity_id.startswith(
            "ocid1.internetgateway"
        )
        and rule.destination == "0.0.0.0/0"

        for rule in rules
    )


def pick_subnet(network):

    if SUBNET_OCID:
        return SUBNET_OCID

    subnets = retry_read(

        lambda: oci.pagination.list_call_get_all_results(
            network.list_subnets,
            compartment_id=COMPARTMENT,
            lifecycle_state="AVAILABLE"
        ).data,

        "Finding subnet"
    )

    for subnet in subnets:

        if subnet.prohibit_public_ip_on_vnic:
            continue

        if has_internet_route(network, subnet.route_table_id):

            log("Internet-connected public subnet found.")
            return subnet.id

    fail("No public subnet with an internet gateway found.")


def pick_image(compute):

    if IMAGE_OCID:
        return IMAGE_OCID

    images = retry_read(

        lambda: compute.list_images(
            compartment_id=COMPARTMENT,
            operating_system=OS_NAME,
            operating_system_version=OS_VERSION,
            shape=SHAPE,
            sort_by="TIMECREATED",
            sort_order="DESC"
        ).data,

        "Finding Ubuntu image"
    )

    preferred = [

        image for image in images

        if "minimal" not in image.display_name.lower()
        and "gpu" not in image.display_name.lower()

    ]

    chosen = (preferred or images or [None])[0]

    if chosen is None:
        fail("No compatible image found.")

    log("Using image: " + chosen.display_name)

    return chosen.id


def public_ip_of(compute, network, instance_id):

    attachments = retry_read(

        lambda: compute.list_vnic_attachments(
            compartment_id=COMPARTMENT,
            instance_id=instance_id
        ).data,

        "Finding instance network"
    )

    for attachment in attachments:

        if attachment.lifecycle_state != "ATTACHED":
            continue

        vnic = retry_read(

            lambda: network.get_vnic(
                attachment.vnic_id
            ).data,

            "Finding public IP"
        )

        if vnic.public_ip:
            return vnic.public_ip

    return None


def wait_until_running(compute, instance_id):

    deadline = time.time() + INSTANCE_WAIT_SECONDS

    state = None

    while time.time() < deadline:

        state = retry_read(

            lambda: compute.get_instance(
                instance_id
            ).data.lifecycle_state,

            "Checking instance state"
        )

        log("Instance state: " + str(state))

        if state in (
            "RUNNING",
            "TERMINATED",
            "TERMINATING"
        ):
            return state

        time.sleep(10)

    return state


# ============================================================
# SUCCESS HANDLER
# ============================================================

def handle_instance(compute, network, instance, size):

    mask(instance.id)

    log(
        f"Launch accepted: {size}. "
        "Waiting for instance state."
    )

    state = wait_until_running(
        compute,
        instance.id
    )

    if state in ("TERMINATED", "TERMINATING"):

        log(
            f"Instance entered {state}. "
            "Will continue searching."
        )

        return False

    ip = public_ip_of(
        compute,
        network,
        instance.id
    )

    if ip:
        mask(ip)

    ip_text = ip or "Not assigned yet. Check OCI Console."

    log(
        f"INSTANCE OBTAINED. State: {state}"
    )

    send_email(

        "OCI A1 instance created",

        f"""Your Oracle Cloud instance has been created.

Name: {DISPLAY_NAME}
Shape: {SHAPE}
Size: {size}
Region: {OCI_CONFIG['region']}
State: {state}
Public IP: {ip_text}
OCID: {instance.id}

SSH connection:

ssh -i <your-private-key> ubuntu@{ip_text}

For Oracle Linux, use opc instead of ubuntu.

Your GitHub sniper will stop automatically.
"""
    )

    mark_done()

    return True


# ============================================================
# MAIN SNIPER
# ============================================================

def run():

    identity = oci.identity.IdentityClient(OCI_CONFIG)
    compute = oci.core.ComputeClient(OCI_CONFIG)
    network = oci.core.VirtualNetworkClient(OCI_CONFIG)

    # Check existing instance first.

    existing = find_existing_instance(compute)

    if existing:

        log(
            "Existing instance detected: "
            + existing.lifecycle_state
        )

        mark_done()
        return

    # Prepare OCI resources.

    ad = pick_availability_domain(identity)
    subnet_id = pick_subnet(network)
    image_id = pick_image(compute)

    deadline = time.time() + RUN_MINUTES * 60

    attempt = 0

    log("OCI A1 sniper is now searching.")
    log(f"Region: {OCI_CONFIG['region']}")
    log(f"Runtime: {RUN_MINUTES} minutes")
    log(f"Capacity wait: {CAPACITY_WAIT_SECONDS} seconds")

    while time.time() < deadline:

        attempt += 1

        log(f"Starting cycle #{attempt}")

        for ocpus, memory in SHAPE_CONFIGS:

            if time.time() >= deadline:
                break

            size = (
                f"{ocpus:g} OCPU/{memory:g} GB"
                if IS_FLEX else "fixed size"
            )

            log(f"Trying {size}")

            details = oci.core.models.LaunchInstanceDetails(

                compartment_id=COMPARTMENT,

                availability_domain=ad,

                display_name=DISPLAY_NAME,

                shape=SHAPE,

                shape_config=(

                    oci.core.models.LaunchInstanceShapeConfigDetails(
                        ocpus=ocpus,
                        memory_in_gbs=memory
                    )

                    if IS_FLEX else None
                ),

                source_details=(
                    oci.core.models.InstanceSourceViaImageDetails(
                        image_id=image_id,
                        boot_volume_size_in_gbs=BOOT_VOLUME_GB
                    )
                ),

                create_vnic_details=(
                    oci.core.models.CreateVnicDetails(
                        subnet_id=subnet_id,
                        assign_public_ip=True
                    )
                ),

                metadata={
                    "ssh_authorized_keys": SSH_PUBLIC_KEY
                }
            )

            try:

                instance = compute.launch_instance(
                    details,
                    retry_strategy=NO_RETRY
                ).data

            except oci.exceptions.ServiceError as error:

                # Capacity shortage: normal situation.

                if is_capacity_error(error):

                    log(
                        f"{size}: OUT OF CAPACITY. "
                        f"Waiting {CAPACITY_WAIT_SECONDS} seconds."
                    )

                    remaining = deadline - time.time()

                    if remaining > 0:
                        time.sleep(
                            min(CAPACITY_WAIT_SECONDS, remaining)
                        )

                    continue

                # Rate limiting.

                if error.status == 429:

                    log(
                        "Oracle rate limit 429. "
                        "Waiting before another request."
                    )

                    remaining = deadline - time.time()

                    if remaining > 0:
                        time.sleep(
                            min(900, remaining)
                        )

                    break

                # Quota errors.

                if (
                    error.code == "LimitExceeded"
                    or "limit" in (error.message or "").lower()
                ):

                    log(
                        "OCI service limit exceeded. "
                        "Checking existing instance."
                    )

                    existing = find_existing_instance(compute)

                    if existing:

                        mark_done()
                        return

                    log(
                        "Check your OCI quota and "
                        "existing A1 allocations."
                    )

                    # Avoid repeatedly requesting a size
                    # that the tenancy cannot provision.
                    return

                # Server errors: launch result can be uncertain.

                if error.status >= 500:

                    log(
                        f"OCI server error HTTP {error.status}. "
                        "Checking for an existing launch."
                    )

                    existing = find_existing_instance(compute)

                    if existing:

                        log("Existing launch detected.")
                        mark_done()
                        return

                    log(
                        "Launch result uncertain. "
                        "Stopping to avoid duplicate requests."
                    )

                    return

                # Other errors need configuration correction.

                raise

            except (ConnectionError, Timeout) as error:

                log(
                    f"Network failure during launch: "
                    f"{type(error).__name__}"
                )

                log("Checking whether Oracle accepted the launch.")

                existing = find_existing_instance(compute)

                if existing:

                    log("Instance detected. Avoiding duplicate.")
                    mark_done()
                    return

                log(
                    "Launch result uncertain. "
                    "Next scheduled run will check again."
                )

                return

            # Launch was accepted.

            if handle_instance(
                compute,
                network,
                instance,
                size
            ):

                return

            # If Oracle accepted but then terminated the
            # instance, continue checking the next shape.

        # Both configurations have been attempted.
        # No additional cycle sleep is necessary because
        # each capacity failure already included a 10-minute wait.

    log(
        f"Run finished after {attempt} cycles. "
        "No capacity obtained."
    )

    log(
        "Normal exit. The next scheduled run will retry."
    )


# ============================================================
# ENTRY POINT
# ============================================================

def main():

    try:

        log("========================================")
        log("OCI A1 CONSERVATIVE SNIPER STARTED")
        log("========================================")

        run()

    except oci.exceptions.ServiceError as error:

        log(
            f"OCI ERROR: HTTP {error.status} "
            f"{error.code}: {error.message}"
        )

        fail(
            "OCI request rejected. "
            "Check credentials, permissions and configuration."
        )

    except oci.exceptions.InvalidConfig:

        fail("Invalid OCI configuration. Check GitHub secrets.")

    except KeyboardInterrupt:

        log("Sniper manually stopped.")
        sys.exit(0)

    except Exception as error:

        fail(
            f"{type(error).__name__}: {error}"
        )


if __name__ == "__main__":
    main()
