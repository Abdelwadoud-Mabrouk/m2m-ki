import argparse
import time
from datetime import datetime, timezone

import yaml
from opcua import Server, ua


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("-c", "--config", default="configs/opcua_benign_001.yaml")
    args = parser.parse_args()

    cfg = load_config(args.config)

    endpoint = cfg.get("endpoint", "opc.tcp://localhost:4840")
    rate_hz = float(cfg.get("rate_hz", 10.0))

    tls = cfg["tls"]
    server_cert = tls["cert"]  # in YAML setzen
    server_key  = tls["key"]   # in YAML setzen

    print(f"[SERVER] Starte OPC UA Server @ {endpoint}")

    server = Server()
    server.set_endpoint(endpoint)
    server.set_server_name("M2M-KI OPC UA Secure Server")

    # TLS aktiv
    server.load_certificate(server_cert)
    server.load_private_key(server_key)

    # Nur sichere Endpoints anbieten
    server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])
    server.set_security_IDs(["Certificate"])  # Nur Zertifikats-Login

    # Namespace + Nodes
    idx = server.register_namespace("urn:Line1Env")
    objects = server.get_objects_node()
    env = objects.add_object(idx, "Line1")

    temp_var = env.add_variable(ua.NodeId("Line1.Temperature", idx), "Temperature", 25.0, ua.VariantType.Double)
    hum_var  = env.add_variable(ua.NodeId("Line1.Humidity", idx), "Humidity", 50.0, ua.VariantType.Double)

    # Schreibrechte korrekt setzen (das ist der wichtige Teil!)
    temp_var.set_writable(True)
    hum_var.set_writable(True)

    server.start()
    print(f"[SERVER] Läuft. NamespaceIndex={idx}")
    print(f"[SERVER] Temperature: {temp_var.nodeid}")
    print(f"[SERVER] Humidity   : {hum_var.nodeid}")
    print("[SERVER] TLS: Basic256Sha256 / SignAndEncrypt")
    print("[SERVER] Beenden: Ctrl+C")

    period = 1.0 / rate_hz
    try:
        # Server schreibt NICHT selbst – das machen good/evil Clients.
        while True:
            time.sleep(period)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        print("[SERVER] Stop.")


if __name__ == "__main__":
    main()
