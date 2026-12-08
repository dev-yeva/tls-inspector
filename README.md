# TLS Inspector

Utility for analyzing TLS protocol components and X.509 certificates, including record headers, handshake messages, extensions, session parameters, and certificate fields.

## Installation

```sh
python -m venv .venv
source .venv/bin/activate  # Linux / macOS / WSL
# .venv\Scripts\activate   # Windows

pip install -r requirements.txt
```

## Usage

```sh
python main.py example.com
TLS inspection of example.com:443
Checked domain: example.com

Protocol:      TLS 1.2
Cipher suite:  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B)
Compression:   none
Session ID:    a10d944fb74484737a4b6ba0202eb99f13804ae6c1e1d153ecdb9b6bbd773b96
Extensions:    server_name, ec_point_formats

Certificate chain (4):
  [0] (leaf)
      Subject:     CN=example.com
      Issuer:      CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
      Serial:      77288510df7e2b1d5b1ebc349a11db61
      Valid from:  2026-11-24 23:48:34 UTC
      Valid until: 2027-02-22 23:53:08 UTC
      Signature:   ecdsa-with-SHA256
      Public key:  EC secp256r1
      SAN (DNS):   example.com, *.example.com
      SHA-256:     56986996436e5efd8e9355479c92c97ac3a5c1d25699783239674cb44d0c5220
  [1] (CA)
      Subject:     CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
      ...
  [2..3] (CA) ...
```