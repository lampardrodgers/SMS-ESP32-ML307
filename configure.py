"""Generate local credentials and public trust anchors. Keep outputs private."""
import argparse
import ipaddress
import json
import os
import re
import secrets
from pathlib import Path
import certifi
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

os.umask(0o077)
parser = argparse.ArgumentParser()
parser.add_argument("server", type=ipaddress.IPv4Address)
parser.add_argument("public_key", type=Path)
parser.add_argument("--port", type=int, default=2222, help="external SSH port")
args = parser.parse_args()
if not 1 <= args.port <= 65535:
    parser.error("invalid port")
user = ser.load_ssh_public_key(args.public_key.read_bytes().strip())
if not isinstance(user, ed25519.Ed25519PublicKey):
    parser.error("use an Ed25519 public key")

def local(path, generate):
    path = Path(path)
    if not path.exists():
        with path.open("xb") as out:
            out.write(generate())
    return path.read_bytes()

psk = local("relay.key", lambda: secrets.token_bytes(32))
if len(psk) != 32:
    raise ValueError("invalid relay key")
der = local("host.der", lambda: ec.generate_private_key(ec.SECP256R1()).private_bytes(
    ser.Encoding.DER, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()))
host = ser.load_der_private_key(der, None)
pub = host.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH)
label = str(args.server) if args.port == 22 else f"[{args.server}]:{args.port}"
Path("known").write_bytes(label.encode() + b" " + pub + b"\n")
import base64
authorized = base64.b64decode(user.public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).split()[1])
with open("keys.h", "w") as out:
    print(f'#define RELAY_IP "{args.server}"', file=out)
    for name, value in (("psk", psk), ("hostkey", der), ("authorized", authorized)):
        print("static const unsigned char "+name+"[]={"+",".join(map(str,value))+"};", file=out)

bundle = Path(certifi.where()).read_text()
roots = [m[2] for m in re.finditer(r'# Label: "([^"]+)"[\s\S]*?(-----BEGIN CERTIFICATE-----[\s\S]*?END CERTIFICATE-----\n)', bundle)
         if re.match('USERTrust RSA|Sectigo Public Server Authentication Root R46|ISRG Root|GTS Root R[14]', m[1])]
if not roots:
    raise ValueError("no matching CA roots in certifi")
Path("roots.h").write_text("static const char roots[]="+json.dumps("".join(roots))+";\n")
