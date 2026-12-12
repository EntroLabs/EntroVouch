# RFC 3161 signed tokens written by OpenSSL, for signature verification

| | |
|---|---|
| What | Timestamp responses made by OpenSSL's `ts -reply` for one small data file, signed by four throwaway timestamping certificates, plus those certificates. Nothing here was written by this project: every token and certificate is OpenSSL's. |
| Made with | OpenSSL 3.5.9 (29 Sep 2026), on Windows, offline, on 2026-12-05, by the script kept here as `make.sh.txt` |
| Timestamping keys | Throwaway self-signed keys made with `openssl req -x509 -days 3650`: P-256, P-384, RSA-2048 (`other`), and an RSA-2048 key whose certificate marks timeStamping NON-critical (`noncrit`). Only the certificates are here; the private keys were not kept. |
| Used here by | `tests/test_tsa_verify.py` |

| File | What it is |
|---|---|
| `data.txt` | the data timestamped (the same bytes as `../openssl_rfc3161/data.txt`) |
| `query.tsq` | `openssl ts -query -data data.txt -sha256 -cert` |
| `response_p256.tsr` | granted reply signed by `p256.crt`: ECDSA P-256 with SHA-256, signing-certificate-v2 attribute |
| `response_p384.tsr` | granted reply signed by `p384.crt`, `signer_digest = sha384`: ECDSA P-384 with SHA-384 |
| `response_other.tsr` | granted reply signed by `other.crt`: RSA PKCS #1 v1.5 with SHA-256 |
| `response_p256_esscertid_v1.tsr` | granted reply signed by `p256.crt` with `ess_cert_id_alg = sha1`: the v1 signing-certificate attribute (ESSCertID, SHA-1) |
| `response_p256_esscertid_sha384.tsr` | granted reply signed by `p256.crt` with `ess_cert_id_alg = sha384`: the v2 attribute with an explicit hash algorithm (added the same day with the same keys; its commands are the last lines of `make.sh.txt`) |
| `p256.crt`, `p384.crt`, `other.crt`, `noncrit.crt` | the four certificates (`noncrit.crt` signs nothing: OpenSSL refuses to sign with it, `invalid signer certificate purpose`) |
| `make.sh.txt` | the script that made them |

OpenSSL refused two cases, so they are not here: an RSA-PSS token (`PKCS7_SIGNER_INFO_set: signing not supported for
this key type`) and a token from the non-critical certificate. `entrovouch.tsa_verify` therefore refuses RSASSA-PSS
rather than verifying it untested.

At the time they were made, `openssl ts -verify -in <response> -data data.txt -CAfile <its certificate>` printed
`Verification: OK` for each of the five responses.

Each line below is the file's SHA-256 and its path under this folder. The test checks every file against this list
and fails on a file that is missing, changed or not listed.

```
dba5dd640e1b9bf6b835b64f941c9e46de9a3ddccb9abd705dc5b814f4682a47  data.txt
4f8e23dbe182a64e4b3fea57f5e13e4135a6cb898cfe42928b89f6a3f01b3dee  make.sh.txt
5a8d5e81f27f1fd7c0384d6d1bbd4c33ef8a5f78771f022921563498c78f7c11  noncrit.crt
47caa595b479108d65ccf990b4654ed33a1dc0d57556f14693254b1bb99542b4  other.crt
9f66e8a9c61663e79d7a7c00b63279a94db86618df0eeb48ad77f868f389c767  p256.crt
ad1d27f252f767f314651254ab9d2da9d686a67084936d431180fcd5333be5fd  p384.crt
245e36e8cd98e4518cebaa6210eb37e4acde14b1f423c42633aecb3a49974cad  query.tsq
23e77ef38a88274faee6d575c83b0db5a923be290e246e29c5c182b7b8176e94  response_other.tsr
4e62afe1ca383914a2de7fe3c99826cc1821119883db8f9a2d6486b144850480  response_p256.tsr
0a3b2abb3f8cf9d5c8d2a710941e65f8d8ece4a8cdf94ec594ea0dbf740ede9a  response_p256_esscertid_sha384.tsr
cb44bc84b118a6dc9089af8184b7118dc4292e191a3847fb5bff06efb2fc06de  response_p256_esscertid_v1.tsr
43d154e1ee3163e4455801f3ef393706497b866edc88ba794064b0e68533ea31  response_p384.tsr
```
