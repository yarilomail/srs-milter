# srs-milter

The Helm chart of the SRS milter of [YariloMail](https://yarilomail.org).
It rewrites the envelope sender of forwarded mail into the SRS domain and turns
bounces to that domain back to the original sender, with a bounded number of
bounces per address; the count is kept in Redis, in SQLite, or not at all.

## Install

The chart needs a Secret with the SRS signing secret and an MX for the SRS
domain that points at the Postfix running this milter; the
[documentation](https://doc.yarilomail.org/latest/relay/srs_milter.html)
covers both, every chart value, and the Postfix side. Then:

```sh
helm install srs-milter oci://ghcr.io/yarilomail/charts/srs-milter \
  --version <version> -n mail -f my-values.yaml
```

## Verify the chart

Each released chart is signed with a keyless cosign signature issued to the
release workflow of this repository:

```sh
cosign verify ghcr.io/yarilomail/charts/srs-milter:<version> \
  --certificate-identity https://github.com/yarilomail/srs-milter/.github/workflows/ci.yaml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## License

AGPL-3.0.
