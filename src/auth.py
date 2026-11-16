"""Simple operator authentication against the private local credentials file."""
import hmac

from src.config_loader import DATA_DIR

CREDENTIALS_FILE = DATA_DIR / "operator_credentials.txt"


def _load_credentials():
    """Read lines in the format: Operator Name | OPERATOR-ID | password."""
    records = {}
    try:
        lines = CREDENTIALS_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return records

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or line.lower().startswith("zerotrust-x initial"):
            continue
        if line.lower().startswith("keep this file"):
            continue
        parts = [part.strip() for part in line.split("|", 2)]
        if len(parts) != 3:
            continue
        name, operator_id, password = parts
        if name and operator_id and password:
            records[operator_id.upper()] = {"name": name, "password": password}
    return records


def initialize_fixed_operators():
    """Validate the private credentials file; never generate or overwrite passwords."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    records = _load_credentials()
    required = {"CS-008", "CS-006", "CS-015", "CS-022"}
    if not required.issubset(records):
        raise RuntimeError(
            f"{CREDENTIALS_FILE} is missing or incomplete. Add all four operator records "
            "in the format: Name | Operator ID | password."
        )
    print(f"      {len(records)} fixed operator credentials loaded from {CREDENTIALS_FILE}")
    return True


def has_operators():
    records = _load_credentials()
    return {"CS-008", "CS-006", "CS-015", "CS-022"}.issubset(records)


def verify(operator_id, password):
    operator_id = operator_id.strip().upper()
    record = _load_credentials().get(operator_id)
    if not record:
        return False
    return hmac.compare_digest(password, record["password"])


def operator_name(operator_id):
    record = _load_credentials().get(operator_id.strip().upper())
    return record["name"] if record else operator_id


if __name__ == "__main__":
    initialize_fixed_operators()
