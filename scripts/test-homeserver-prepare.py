#!/usr/bin/env python3
"""Prepare ephemeral state for a throwaway Synapse or Conduit test homeserver.

Everything is generated fresh, under an ignored `build/` path (default
build/tmp/test-homeserver), with mode 0700 on the directory and 0600 on
credential/key/config files:

  - random throwaway account username and password (credentials.json, 0600)
  - random server secrets (registration_shared_secret, macaroon_secret_key,
    form_secret), written only into the homeserver config (0600)
  - a local test CA and a server certificate with SAN DNS:<server-name>
  - homeserver config for Synapse (homeserver.yaml) or Conduit (conduit.toml)
  - mapping.json: the VIOLET_NET_HOSTS entry the QEMU relay needs

Secrets are never written to stdout/stderr or passed on a command line. Only
non-secret paths, the server name, ports and the mapping are printed.

Python 3.9+; standard library plus `openssl` for certificates.
"""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys


NAME_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def fail(message):
    print("prepare: error: " + message, file=sys.stderr)
    sys.exit(1)


def validate_name(name):
    if len(name) > 253:
        fail("server name is longer than 253 bytes")
    labels = name.split(".")
    if len(labels) < 2:
        fail("server name must be a dotted DNS name, e.g. indigo-hs.test")
    for label in labels:
        if not NAME_LABEL.match(label):
            fail("invalid DNS label in server name: %r" % label)
    last = labels[-1]
    if not any(c.isalpha() for c in last):
        fail("the last label of the server name must not be numeric")
    lowered = name.lower()
    if lowered == "localhost" or lowered.endswith(".localhost"):
        fail("server name must not be localhost (the guest resolver returns loopback, never a stand-in)")
    if lowered.endswith(".violet"):
        fail("server name must not end in .violet (the relay treats those as companion endpoints)")
    try:
        socket.inet_aton(name)
        fail("server name must not be an IPv4 address")
    except OSError:
        pass


def under_build(repo_root, state_dir):
    root = Path(repo_root).resolve()
    target = Path(state_dir).resolve()
    build = (root / "build").resolve()
    try:
        target.relative_to(build)
    except ValueError:
        fail("state dir must be inside %s (ignored by git): %s" % (build, target))
    if target == build:
        fail("state dir must be a subdirectory of %s" % build)
    return target


def write_private(path, data, mode=0o600):
    path = Path(path)
    tmp = path.with_name("." + path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data.encode("utf-8") if isinstance(data, str) else data)
    finally:
        os.close(fd)
    os.chmod(str(tmp), mode)
    os.replace(str(tmp), str(path))


def run_openssl(args):
    result = subprocess.run(["openssl", *args], capture_output=True, text=True)
    if result.returncode != 0:
        # openssl stderr contains paths and OpenSSL errors, never our secrets.
        fail("openssl %s failed: %s" % (args[0], result.stderr.strip()))
    return result


def make_certificates(state, name, ca_cn="Indigo local test homeserver CA"):
    """Create the throwaway local CA and server certificate (SAN DNS:name).

    Validity is backdated (2020-01-01 to 2035-01-01 UTC) via `openssl ca`
    so a guest whose wall clock starts at the VioletOS build/source epoch
    (before SNTP sync) accepts the certificate instead of failing with
    "certificate not valid yet"; the current date and the build epoch both
    fall inside the window.
    """
    ca_key = state / "ca-key.pem"
    ca_pem = state / "ca.pem"
    server_key = state / "server-key.pem"
    server_csr = state / "server.csr"
    server_ext = state / "server.ext"
    server_pem = state / "server.pem"
    work = state / "ca-work"
    if work.exists():
        shutil.rmtree(str(work))
    work.mkdir(mode=0o700)
    (work / "newcerts").mkdir(mode=0o700)
    (work / "index.txt").write_text("", encoding="utf-8")
    (work / "serial").write_text("1000\n", encoding="utf-8")
    ca_key_work = work / "ca.key"
    ca_csr = work / "ca.csr"
    ca_pem_work = work / "ca.pem"
    ca_cnf = work / "ca.cnf"
    write_private(ca_cnf, (
        "[ca]\n"
        "default_ca = CA_default\n"
        "[CA_default]\n"
        "dir = %s\n"
        "database = $dir/index.txt\n"
        "serial = $dir/serial\n"
        "new_certs_dir = $dir/newcerts\n"
        "certificate = $dir/ca.pem\n"
        "private_key = $dir/ca.key\n"
        "default_md = sha256\n"
        "policy = policy_any\n"
        "unique_subject = no\n"
        "[policy_any]\n"
        "commonName = supplied\n"
        "[ca_ext]\n"
        "basicConstraints = critical,CA:TRUE\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid:always\n"
    ) % work, 0o600)
    startdate = "20200101000000Z"
    enddate = "20350101000000Z"

    run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key_work)])
    os.chmod(str(ca_key_work), 0o600)
    run_openssl(["req", "-new", "-sha256", "-key", str(ca_key_work),
                 "-subj", "/CN=" + ca_cn, "-out", str(ca_csr)])
    run_openssl(["ca", "-batch", "-selfsign", "-config", str(ca_cnf),
                 "-keyfile", str(ca_key_work), "-in", str(ca_csr),
                 "-out", str(ca_pem_work),
                 "-startdate", startdate, "-enddate", enddate,
                 "-extensions", "ca_ext"])
    os.chmod(str(ca_pem_work), 0o644)
    shutil.copyfile(str(ca_key_work), str(ca_key))
    os.chmod(str(ca_key), 0o600)
    shutil.copyfile(str(ca_pem_work), str(ca_pem))
    os.chmod(str(ca_pem), 0o644)

    run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(server_key)])
    os.chmod(str(server_key), 0o600)
    run_openssl(["req", "-new", "-sha256", "-key", str(server_key), "-subj", "/CN=" + name, "-out", str(server_csr)])
    write_private(server_ext, (
        "subjectAltName=DNS:%s\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n" % name
    ), 0o600)
    (work / "serial").write_text("1001\n", encoding="utf-8")
    # SHA-256 explicitly: LibreSSL may sign ECDSA with SHA-1 otherwise.
    run_openssl(["ca", "-batch", "-config", str(ca_cnf),
                 "-in", str(server_csr), "-out", str(server_pem),
                 "-startdate", startdate, "-enddate", enddate,
                 "-extfile", str(server_ext)])
    os.chmod(str(server_pem), 0o644)
    for leftover in (server_csr, server_ext):
        try:
            leftover.unlink()
        except OSError:
            pass
    shutil.rmtree(str(work), ignore_errors=True)
    return ca_pem, server_pem, server_key

def q(value):
    return json.dumps(str(value))


def synapse_config(state, name, http_port, tls_port, secrets_map, bind_address):
    media = state / "media"
    media.mkdir(mode=0o700, exist_ok=True)
    return """# Generated by scripts/test-homeserver-prepare.py -- throwaway local test only.
server_name: {name}
public_baseurl: {baseurl}
pid_file: {pid}
signing_key_path: {signing}
media_store_path: {media}
listeners:
  - port: {http_port}
    type: http
    bind_addresses: [{bind}]
    tls: false
    x_forwarded: false
    resources:
      - names: [client]
        compress: false
database:
  name: sqlite3
  args:
    database: {db}
# Loopback-only throwaway server: open registration is enabled so the test
# script can create its ephemeral account via the Client-Server API. Never
# expose this listener or proxy to an untrusted network.
enable_registration: true
enable_registration_without_verification: true
registration_shared_secret: {reg_secret}
macaroon_secret_key: {macaroon}
form_secret: {form_secret}
report_stats: false
suppress_key_server_warning: true
serve_server_wellknown: false
url_preview_enabled: false
allow_public_rooms_over_federation: false
trusted_third_party_id_servers: []
max_upload_size: "1M"
enable_metrics: false
# Simplified Sliding Sync (MSC3575/MSC4186), endpoint
# POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync.
# Defaults to true on recent Synapse; set explicitly so the test config is
# self-documenting and works on versions where the default was false.
experimental_features:
  msc3575_enabled: true
# Loopback throwaway server: raise login rate limits so the test scripts
# (register, check, probe, test-config, second device) do not hit 429.
rc_login:
  address:
    per_second: 1000
    burst_count: 1000
  account:
    per_second: 1000
    burst_count: 1000
  failed_attempts:
    per_second: 1000
    burst_count: 1000
""".format(
        name=q(name),
        baseurl=q("https://%s/" % name),
        pid=q(state / "synapse.pid"),
        signing=q(state / "synapse.signing.key"),
        media=q(media),
        http_port=http_port,
        bind=q(bind_address),
        db=q(state / "homeserver.db"),
        reg_secret=q(secrets_map["registration_shared_secret"]),
        macaroon=q(secrets_map["macaroon_secret_key"]),
        form_secret=q(secrets_map["form_secret"]),
    )


def conduit_config(state, name, http_port, bind_address):
    return """# Generated by scripts/test-homeserver-prepare.py -- throwaway local test only.
# Keys follow Conduit 0.8-style configs; adjust for another Conduit/conduwuit
# version if it expects a different key name (see the runbook).
[global]
server_name = {name}
database_path = {db}
port = {http_port}
address = {bind}
allow_registration = true
allow_federation = false
allow_check_for_updates = false
trusted_servers = []
max_request_size = 2000000
""".format(name=q(name), db=q(state / "conduit.db"), http_port=http_port, bind=q(bind_address))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--implementation", choices=["synapse", "conduit"], default="synapse")
    parser.add_argument("--name", default="indigo-hs.test")
    parser.add_argument("--http-port", type=int, default=8008)
    parser.add_argument("--tls-port", type=int, default=8448)
    parser.add_argument("--bind-address", default="127.0.0.1",
                        help="homeserver listener bind address (use 0.0.0.0 only inside a container whose published port is loopback-only)")
    parser.add_argument("--force", action="store_true", help="replace an existing state directory")
    args = parser.parse_args()

    os.umask(0o077)
    validate_name(args.name)
    for label, port in (("http", args.http_port), ("tls", args.tls_port)):
        if not 1 <= port <= 65535:
            fail("%s port out of range: %d" % (label, port))
    if args.http_port == args.tls_port:
        fail("http and tls ports must differ")

    state = under_build(args.repo_root, args.state_dir)
    if state.exists():
        if any(state.iterdir()):
            if not args.force:
                fail("state dir %s is not empty; stop the server and pass --force or --purge first" % state)
            shutil.rmtree(str(state))
        else:
            state.rmdir()
    state.mkdir(parents=True, mode=0o700)
    os.chmod(str(state), 0o700)

    username = "throwaway_" + secrets.token_hex(4)
    password = secrets.token_urlsafe(24)
    secrets_map = {
        "registration_shared_secret": secrets.token_urlsafe(48),
        "macaroon_secret_key": secrets.token_urlsafe(48),
        "form_secret": secrets.token_urlsafe(48),
    }

    ca_pem, server_pem, server_key = make_certificates(state, args.name)

    creds = {
        "implementation": args.implementation,
        "server_name": args.name,
        "base_url": "https://%s/" % args.name,
        "http_host": "127.0.0.1",
        "http_port": args.http_port,
        "tls_port": args.tls_port,
        "username": username,
        "password": password,
        "device_id": "INDIGO_TEST",
        "ca_cert": str(ca_pem),
        "mapping_file": str(state / "mapping.json"),
    }
    write_private(state / "credentials.json", json.dumps(creds, indent=2, sort_keys=True) + "\n", 0o600)
    mapping = {args.name: "127.0.0.1:%d" % args.tls_port}
    write_private(state / "mapping.json", json.dumps(mapping) + "\n", 0o644)

    if args.implementation == "synapse":
        config = synapse_config(state, args.name, args.http_port, args.tls_port, secrets_map, args.bind_address)
        write_private(state / "homeserver.yaml", config, 0o600)
    else:
        config = conduit_config(state, args.name, args.http_port, args.bind_address)
        write_private(state / "conduit.toml", config, 0o600)

    # Non-secret summary only. Never print credentials or secret values.
    print("prepare: state_dir=%s" % state)
    print("prepare: implementation=%s" % args.implementation)
    print("prepare: server_name=%s" % args.name)
    print("prepare: http=%s:%d tls=127.0.0.1:%d" % (args.bind_address, args.http_port, args.tls_port))
    print("prepare: ca_cert=%s" % ca_pem)
    print("prepare: server_cert=%s server_key=%s" % (server_pem, server_key))
    print("prepare: mapping=%s" % json.dumps(mapping))
    print("prepare: credentials_file=%s (mode 0600; values not printed)" % (state / "credentials.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
