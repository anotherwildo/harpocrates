Test fixtures made with GnuPG 2.4.4. These are throwaway test keys, not real ones.
- nopass.sec.asc: secret key with no passphrase
- haspass.sec.asc: secret key with passphrase "haspass"
- ocb-mixed.{asc,gpg}: "mixed recipients test\n" encrypted to both keys (GnuPG OCB packet)
- expired.sec.asc: secret key with passphrase "expired", made with --faked-system-time. The key, an encryption subkey and a signing subkey expired on 2025-01-01; an older encryption subkey expired on 2024-06-01
- expired.subkeys.asc: the same key from --export-secret-subkeys, so without its main secret key
