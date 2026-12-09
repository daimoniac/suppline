<p align="center">
  <img src="https://suppline.cloud/brand/logo-stacked.svg" alt="suppline" width="240"/>
</p>

# suppline

suppline is a self-hosted gate for the third-party container images your Kubernetes clusters run: it mirrors them into your registry, rescans every digest with Trivy, blocks known-exploited (CISA KEV) CVEs and malicious packages, and signs a verdict that Kyverno checks before a pod starts.

- Website and docs: https://suppline.cloud
- Source, issues and releases: https://github.com/daimoniac/suppline
- Helm chart: `oci://ghcr.io/daimoniac/charts/suppline`

## Images

The same image is published to GitHub Container Registry and to Docker Hub. GHCR is the primary registry; this repository is a mirror with the same tags.

```bash
docker pull ghcr.io/daimoniac/suppline:latest
docker pull daimon666/suppline:latest
```

Tags: `X.Y.Z`, `X.Y`, `X` and `latest`.

## Try it

No credentials, no clone. Docker Compose 2.23.1 or newer:

```bash
curl -fsSLO https://github.com/daimoniac/suppline/releases/latest/download/docker-compose.eval.yml
docker compose -f docker-compose.eval.yml up -d
```

Open http://localhost:8080 and log in with API key `demo`. Details: https://suppline.cloud/docs/eval/

## License

Apache 2.0
