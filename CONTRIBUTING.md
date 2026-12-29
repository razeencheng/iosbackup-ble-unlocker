# Contributing to iosbackup-ble-unlocker

Thank you for your interest in contributing!

## License

By submitting a pull request or contribution, you agree that your contribution is licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`).

## Local Verification Before Opening a PR

Run all three host-side test suites locally (no ESP32 hardware required):

```bash
# 1. Host Unity C unit tests
make -C firmware/test_host clean test

# 2. Web Provisioner automated tests (CSP, zero-CDN, WebCrypto Vector #1, i18n parity, forbidden keys)
node --test web-provisioner/test/provisioner.test.mjs

# 3. Offline Python CLI self-test
python3 cli/iosbk-provision/iosbk_provision.py --self-test
```

To verify reproducible firmware builds for both targets (`esp32c3` and `esp32s3`):

```bash
for target in esp32c3 esp32s3; do
  docker run --rm --entrypoint /bin/bash \
    -v "$PWD:/project" -w /project/firmware \
    -e SOURCE_DATE_EPOCH=1767225600 \
    espressif/idf:v6.0.3 -c "
      . \"\${IDF_PATH}/export.sh\"
      idf.py -B build-${target} \
        -DSDKCONFIG=\"build-${target}/sdkconfig\" \
        -DSDKCONFIG_DEFAULTS=\"sdkconfig.defaults;sdkconfig.defaults.${target}\" \
        -DIDF_TARGET=${target} build
    "
done
```

## Security & Privacy Rules for PRs

- Never commit real Wi-Fi credentials, iPhone passcodes, UDIDs, private LAN IPs, SPKI fingerprints, TLS private keys, or Pairing Bundles.
- Preserve strict zero-CDN CSP (`connect-src 'self'` on `index.html`, `connect-src 'none'` on `provision.html`, zero inline scripts/styles).
- Preserve bit-exact compatibility with `protocol_vectors.json` across C, JavaScript, and Python implementations.
- Keep `README.md` / `README.zh-CN.md` and `web-provisioner/assets/i18n.js` bilingual dictionaries in sync when changing user-facing features.
