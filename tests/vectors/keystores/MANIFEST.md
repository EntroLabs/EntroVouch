# Keystores written by OpenSSL and the JDK's keytool, for pq_discover

| | |
|---|---|
| What | Nine throwaway keystores: seven PKCS #12 (RFC 7292), one JKS and one JCEKS. Nothing here was written by this project. |
| Made with | OpenSSL 3.5.9 (29 Sep 2026) and keytool from Microsoft Build of OpenJDK 17.0.18, on Windows, offline, on 2026-12-05, by the script kept here as `make.sh.txt` (the last three were added later the same day with the same keys; their commands are its last lines) |
| Passwords | every store and key password is `throwaway`; the keys protect nothing and were made for this purpose |
| Used here by | `tests/test_pq_keystores.py` |

What the outside tools printed for each, which the test holds `pq_discover` to (OpenSSL `pkcs12 -info -noout -legacy`;
keytool `-list -v`):

| File | Outside reading |
|---|---|
| `openssl_default.p12` | MAC sha256; encrypted data PBES2, PBKDF2, AES-256-CBC (certificate bag inside); data with a shrouded key bag, PBES2, PBKDF2, AES-256-CBC |
| `openssl_certs_clear.p12` | MAC sha256; data with a certificate bag (the P-384 certificate, `-certpbe NONE`); data with a shrouded key bag, PBES2 AES-256-CBC |
| `openssl_trust_only.p12` | MAC sha256; data with a certificate bag only (the RSA-2048 certificate, `-nokeys`) |
| `openssl_legacy.pfx` | MAC sha1; encrypted data pbeWithSHA1And40BitRC2-CBC; shrouded key bag pbeWithSHA1And3-KeyTripleDES-CBC (`-legacy`) |
| `keytool.p12` | MAC sha256; shrouded key bag and encrypted data, both PBES2, PBKDF2, AES-256-CBC |
| `keytool.jks` | entry `ec`: trustedCertEntry, SHA256withECDSA, 384-bit EC (secp384r1); entry `k`: PrivateKeyEntry, SHA256withRSA, 3072-bit RSA |
| `openssl_pbmac1.p12` | MAC: PBMAC1 using PBKDF2 (RFC 9579, `-pbmac1_pbkdf2`); encrypted data and shrouded key bag, PBES2, PBKDF2, AES-256-CBC |
| `openssl_des.p12` | MAC sha1; encrypted data and shrouded key bag, pbeWithSHA1AndDES-CBC (`-legacy -keypbe PBE-SHA1-DES -certpbe PBE-SHA1-DES`) |
| `keytool.jceks` | entry `k`: PrivateKeyEntry, SHA384withECDSA, 384-bit EC (secp384r1); entry `s`: SecretKeyEntry (AES-256) |

Each line below is the file's SHA-256 and its name. The test checks every file against this list.

```
a78d035740702102af2472cd0cda38a74b04bd85ca4aab94cabb13c4530a545f  keytool.jceks
dff8e1adb16f58978e92668cc30b82f3af9c765a7e4f392f969dc009e4894fbc  keytool.jks
c6e392c958d869d2c592924488aa613ffac0511ac9bb022d54689ad18d1f5629  keytool.p12
09445fe4336a174d80b11d7e507621e6b9cb9573dd543605e2c2bbe2b7250b8e  make.sh.txt
c01696539c4b483f34142f962de77f4368523818cfab6226988349e6717b66d5  openssl_certs_clear.p12
9a314a7acd12e41af2f956bafc53e2a0ecc1b5e6d4fcc7aa999afcfc1d6d7381  openssl_default.p12
af3961c30cb5dd4dd2fdc01de838c0d371e28ce70a1545bf41f73579dce6e25a  openssl_des.p12
10405a8dd8dfeea3bb40eb81d34dfff35e294c5928d858cf8f6248291c1c3c00  openssl_legacy.pfx
e8eedb349d3c865de0a91ca15baca39fdb93eff06fa8f8786023596d1cf646f2  openssl_pbmac1.p12
f71545aaf17f9fbe524f724e1acf6a19a9bd53ee49672e6eb06cd3569456b2b0  openssl_trust_only.p12
```
