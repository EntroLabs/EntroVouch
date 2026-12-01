# RFC 3161 test data written by OpenSSL

| | |
|---|---|
| What | Timestamp queries, responses and a bare token made by OpenSSL's `ts` command, for one small data file. Nothing here was written by this project: the queries are OpenSSL's, and so is every token. |
| Made with | OpenSSL 3.5.9 (29 Sep 2026), on Windows, offline, on 2026-11-20 |
| Timestamping key | A throwaway self-signed key made for this purpose with `openssl req -x509 -newkey rsa:2048 -days 2` and the extension `extendedKeyUsage = critical,timeStamping`. Only its certificate, `tsa.crt`, is here; the private key was not kept. The certificate has expired by design, so `openssl ts -verify` needs `-no_check_time` (or an `-attime` inside its two days) to check a signature with it. |
| Used here by | `tests/test_timestamp_openssl_vectors.py` |

| File | The command that wrote it |
|---|---|
| `data.txt`, `other.txt` | written by hand: the data a timestamp is asked for, and a file no token here covers |
| `query_sha256.tsq` | `openssl ts -query -data data.txt -sha256 -cert` (a nonce and the certificate request, OpenSSL's defaults with `-cert`) |
| `query_sha256.txt` | `openssl ts -query -in query_sha256.tsq -text`: OpenSSL's own printout of that query, which the test reads the nonce from |
| `response_sha256.tsr` | `openssl ts -reply -queryfile query_sha256.tsq` with the throwaway key: a granted response |
| `token_sha256.tst` | the same reply with `-token_out`: the bare token, without the response around it |
| `query_sha256_no_nonce.tsq`, `response_sha256_no_nonce.tsr` | the same data asked with `-no_nonce` and no `-cert`, and its granted response |
| `query_sha512.tsq`, `response_sha512.tsr` | the same data asked with `-sha512`, and its granted response |
| `query_refused.tsq`, `response_refused.tsr` | the same data asked under a policy the key does not serve (`-tspolicy 1.2.3.4.99`), and the rejection OpenSSL answers with |
| `tsa.crt` | the throwaway key's certificate |

At the time they were made, `openssl ts -verify -in response_sha256.tsr -queryfile query_sha256.tsq -CAfile tsa.crt`
and the same with `-data data.txt` both printed `Verification: OK`.

Each line below is the file's SHA-256 and its path under this folder. The test checks every file against this list
and fails on a file that is missing, changed or not listed.

```
dba5dd640e1b9bf6b835b64f941c9e46de9a3ddccb9abd705dc5b814f4682a47  data.txt
64f82c16644f4c9642bef88ad9f966b27ba4f5722b8a10fb02af898d9b92bd02  other.txt
b5b16f4aa2e94c73cc4d327fd4f5c98d9dc4310566a69052f8a9b9fc7c91029b  query_refused.tsq
fc32659c54478e5964341e6b7ae75f663fbdd3531a26872f4bb66ac9c0b7b8fc  query_sha256.tsq
b48f6049496251067104da4b3551cf6b863d792cadf49297f2ad30d0197872f9  query_sha256.txt
f1a7edcdc774013b2f55dd9b89f682ce3482a9ecde747aa6f6d703e50d89921a  query_sha256_no_nonce.tsq
fe7317d877c16173e42bae2acd8162aa211e141a2e6b565a7d0c73ddfb0f109b  query_sha512.tsq
ea1506a06d0e856b9c1f9941ba184a3c978701ce638d2ee472a6c0e6d7ab3292  response_refused.tsr
a0349ded0164bc61e02e7c0c63491d10384be49649e7e5fdb48a913afd21b8ef  response_sha256.tsr
7b1efdf390c82ae23a9997a2ecbc1240a71dc9a72f0b311effe4a47c3b4edd50  response_sha256_no_nonce.tsr
bad8f861ddfabac8af9df7b0c0e70bbfe8159e06719439646b6133b0a71d77a2  response_sha512.tsr
ac95830850a17f47cd70b48c8610405b067c22d9d9e1764d39c6784ea3c3eece  token_sha256.tst
7f4d4028b2f8a62b95fffd8ac57f946bc9a73bcf6c3d390311eb05d1ead5466f  tsa.crt
```
