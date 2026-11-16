"""Broker-level ACL enforcement through the Mosquitto Dynamic Security plugin
(FR-21, FR-22, FR-23, C-3, SEC-02, SEC-03, SEC-04).

Every device has one role per ACL profile ("ztx_dev01_full", ...). Applying a
profile = removing the device's other ztx roles and adding the wanted one. The
Deny-all profile has no rules, so it simply means "no ztx role at all" while the
broker's default ACL access is "deny".
"""
import json
import threading

import paho.mqtt.client as mqtt

CONTROL_TOPIC = "$CONTROL/dynamic-security/v1"
RESPONSE_TOPIC = CONTROL_TOPIC + "/response"


class ACLError(Exception):
    pass


class BrokerUnreachable(ACLError):
    pass


def role_name(device_id, profile):
    return f"ztx_{device_id}_{profile.lower().replace('-', '_')}"


def profile_rules(cfg, profile, device_id):
    rules = cfg.acl_profiles[profile]
    fill = lambda topics: [t.replace("{device_id}", device_id) for t in topics]
    return fill(rules["publish"]), fill(rules["subscribe"])


class ACLManager:
    def __init__(self, cfg, secrets):
        self.cfg = cfg
        self.timeout = float(cfg.broker["acl_timeout_seconds"])
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._reply = threading.Event()
        self._response = None
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ztx-acl-manager")
        self.client.username_pw_set(cfg.broker["admin_user"], secrets["admin"])
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self.client.on_disconnect = self._on_disconnect
        self.client.reconnect_delay_set(1, 5)

    # ------------------------------------------------------------ connection
    def connect(self):
        try:
            self.client.connect(self.cfg.broker["host"], self.cfg.broker["port"], keepalive=30)
        except OSError as exc:
            raise BrokerUnreachable(
                f"Broker not reachable at {self.cfg.broker['host']}:{self.cfg.broker['port']} ({exc})")
        self.client.loop_start()
        if not self._ready.wait(self.timeout):
            raise ACLError("ACL manager could not log in to the broker as admin. "
                           "Run scripts/init_project.py and scripts/setup_broker.py first.")

    def close(self):
        self.client.loop_stop()
        self.client.disconnect()

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code == 0:
            client.subscribe(RESPONSE_TOPIC, qos=1)
            self._ready.set()

    def _on_disconnect(self, client, userdata, flags, reason_code, properties):
        self._ready.clear()

    def _on_message(self, client, userdata, msg):
        try:
            self._response = json.loads(msg.payload.decode("utf-8"))
        except ValueError:
            return
        self._reply.set()

    # --------------------------------------------------------------- commands
    def send(self, commands):
        """Send dynsec commands, return the list of responses (same order)."""
        with self._lock:
            if not self._ready.wait(self.timeout):
                raise BrokerUnreachable("Broker not reachable (ACL manager disconnected)")
            self._reply.clear()
            self._response = None
            self.client.publish(CONTROL_TOPIC, json.dumps({"commands": commands}), qos=1)
            if not self._reply.wait(self.timeout):
                raise ACLError("Timeout waiting for the broker's ACL response")
            responses = self._response.get("responses", [])
            if len(responses) != len(commands):
                raise ACLError(f"Unexpected ACL response: {self._response}")
            return responses

    @staticmethod
    def _errors(commands, responses, tolerate=()):
        bad = []
        for cmd, resp in zip(commands, responses):
            err = resp.get("error")
            if err and not any(t in err.lower() for t in tolerate):
                bad.append(f"{cmd['command']}: {err}")
        return bad

    # ----------------------------------------------------------- enforcement
    def apply_profile(self, device_id, profile):
        """FR-22. Returns True when the broker confirmed the change."""
        cmds = []
        for p in self.cfg.acl_profiles:
            pub, sub = profile_rules(self.cfg, p, device_id)
            if pub or sub:
                cmds.append({"command": "removeClientRole", "username": device_id,
                             "rolename": role_name(device_id, p)})
        pub, sub = profile_rules(self.cfg, profile, device_id)
        if pub or sub:
            cmds.append({"command": "addClientRole", "username": device_id,
                         "rolename": role_name(device_id, profile)})
        responses = self.send(cmds)
        # removing a role the device does not have is fine; adding must succeed
        failed = [f"{c['command']}: {r['error']}" for c, r in zip(cmds, responses)
                  if r.get("error") and c["command"] == "addClientRole"]
        if failed:
            raise ACLError("; ".join(failed))
        return True

    # ----------------------------------------------------- one-time set-up
    def setup_default_acl(self):
        """Deny everything unless a role allows it (SEC-03)."""
        acls = [{"acltype": t, "allow": False}
                for t in ("publishClientSend", "publishClientReceive", "subscribe", "unsubscribe")]
        self._must([{"command": "setDefaultACLAccess", "acls": acls}])

    def setup_gateway(self, password):
        user = self.cfg.broker["gateway_user"]
        topic = "zerotrustx/devices/+/telemetry"
        self._must([{"command": "deleteRole", "rolename": "ztx_gateway"}], tolerate=("not found", "does not exist"))
        self._must([
            {"command": "createRole", "rolename": "ztx_gateway"},
            {"command": "addRoleACL", "rolename": "ztx_gateway", "acltype": "subscribePattern",
             "topic": topic, "allow": True, "priority": 0},
            {"command": "addRoleACL", "rolename": "ztx_gateway", "acltype": "publishClientReceive",
             "topic": topic, "allow": True, "priority": 0},
        ])
        self._ensure_client(user, user, password)
        self._must([{"command": "addClientRole", "username": user, "rolename": "ztx_gateway"}],
                   tolerate=("already", "internal error"))

    def setup_device(self, device_id, password):
        for p in self.cfg.acl_profiles:
            pub, sub = profile_rules(self.cfg, p, device_id)
            if not (pub or sub):
                continue
            rname = role_name(device_id, p)
            self._must([{"command": "deleteRole", "rolename": rname}],
                       tolerate=("not found", "does not exist"))
            cmds = [{"command": "createRole", "rolename": rname}]
            for t in pub:
                cmds.append({"command": "addRoleACL", "rolename": rname, "acltype": "publishClientSend",
                             "topic": t, "allow": True, "priority": 0})
            for t in sub:
                for acltype in ("subscribeLiteral", "publishClientReceive", "unsubscribeLiteral"):
                    cmds.append({"command": "addRoleACL", "rolename": rname, "acltype": acltype,
                                 "topic": t, "allow": True, "priority": 0})
            self._must(cmds)
        self._ensure_client(device_id, device_id, password)

    def _ensure_client(self, username, clientid, password):
        resp = self.send([{"command": "createClient", "username": username,
                           "password": password, "clientid": clientid}])[0]
        if resp.get("error"):
            if "exists" not in resp["error"].lower():
                raise ACLError(f"createClient {username}: {resp['error']}")
            self._must([{"command": "setClientPassword", "username": username, "password": password}])

    def _must(self, commands, tolerate=()):
        bad = self._errors(commands, self.send(commands), tolerate)
        if bad:
            raise ACLError("; ".join(bad))
