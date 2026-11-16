"""Create the broker users, roles and the device records (FR-01, SEC-03, SEC-04).

The broker must be running. `python run_all.py` does this step for you.
Safe to run many times.
"""
import _bootstrap  # noqa: F401
import sys

from src.acl_manager import ACLError, ACLManager, BrokerUnreachable
from src.config_loader import ConfigError, device_ids, load_config, load_secrets
from src.database import Database


def setup(cfg=None, secrets=None, log=print):
    cfg = cfg or load_config()
    secrets = secrets or load_secrets()
    db = Database(cfg.db_path)
    acl = ACLManager(cfg, secrets)
    acl.connect()
    try:
        log("  default ACL = deny everything")
        acl.setup_default_acl()
        log("  gateway user + role")
        acl.setup_gateway(secrets["gateway"])
        for dev in device_ids(cfg):
            acl.setup_device(dev, secrets["devices"][dev])
            db.register_device(dev, cfg.simulator["device_type"], dev)
            row = db.get_device(dev)
            profile = cfg.profile_for_state(row["current_state"])
            acl.apply_profile(dev, profile)
            db.set_current_acl(dev, profile)
        log(f"  {len(device_ids(cfg))} devices registered (score 100, state Trusted unless already changed)")
    finally:
        acl.close()
        db.close()


if __name__ == "__main__":
    try:
        setup()
        print("Broker set-up finished.")
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}")
        sys.exit(1)
    except (BrokerUnreachable, ACLError) as exc:
        print(f"ERROR: {exc}\nIs the broker running?  (start the system with python run_all.py)")
        sys.exit(1)
