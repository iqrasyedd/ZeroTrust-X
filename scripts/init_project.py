"""One-time project set-up. Run once:   python scripts/init_project.py

  1. creates data/ and broker/device passwords (data/secrets.json)
  2. writes mosquitto/mosquitto.conf and the Dynamic Security admin account
  3. creates the SQLite database
  4. validates the private operator credentials file
  5. trains the Isolation Forest model
"""
import _bootstrap  # noqa: F401
import secrets as pysecrets
import sys

from src import auth
from src.broker_tools import BrokerToolsError, init_dynsec_file, write_conf
from src.config_loader import (DATA_DIR, ConfigError, device_ids, load_config, load_secrets,
                               save_secrets, secrets_path)
from src.database import Database
from src.detector import train_model


def main():
    try:
        cfg = load_config()
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}")
        sys.exit(1)

    print("[1/5] Creating data folder and passwords ...")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if secrets_path().exists():
        secrets = load_secrets()
    else:
        secrets = {"admin": pysecrets.token_urlsafe(12), "gateway": pysecrets.token_urlsafe(12), "devices": {}}
    for dev in device_ids(cfg):
        secrets["devices"].setdefault(dev, pysecrets.token_urlsafe(12))
    save_secrets(secrets)

    print("[2/5] Writing Mosquitto configuration ...")
    try:
        conf = write_conf(cfg)
        created = init_dynsec_file(cfg.broker["admin_user"], secrets["admin"])
    except BrokerToolsError as exc:
        print(f"ERROR: {exc}")
        sys.exit(1)
    print(f"      {conf}  (admin account {'created' if created else 'already existed'})")

    print("[3/5] Creating the database ...")
    Database(cfg.db_path).close()

    print("[4/5] Checking fixed operator credentials ...")
    try:
        auth.initialize_fixed_operators()
    except RuntimeError as exc:
        print(f"CREDENTIAL ERROR: {exc}")
        sys.exit(1)

    print("[5/5] Training the Isolation Forest model ...")
    train_model(cfg, log=lambda s: print("      " + s))

    print("\nSet-up finished. Next step:   python run_all.py")


if __name__ == "__main__":
    main()
