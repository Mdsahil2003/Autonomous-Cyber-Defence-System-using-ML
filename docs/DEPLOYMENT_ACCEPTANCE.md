# Deployment acceptance runbook

Run on an authorized Docker host and staging target. Use an approved staging hostname with TLS termination and a private Docker network or a loopback-only upstream. Keep the previous image ID, volume, and pre-change backup until verification completes. Use synthetic events and disposable accounts. Inject credentials at process start via the staging secret manager. Record setting names and status codes only.

## Host preflight and build

```powershell
docker version
docker info --format '{{.OSType}}'
docker context show
docker build --pull --no-cache -t sentinel-soc:acceptance .
docker image inspect --format '{{.Id}} {{.Config.User}}' sentinel-soc:acceptance
docker volume create sentinel-soc-acceptance
docker run --rm -it --mount source=sentinel-soc-acceptance,target=/var/lib/sentinel sentinel-soc:acceptance python src/soc.py account staging-analyst analyst
```

Use a Linux engine for the Debian-based image. Run the service with a dedicated volume. The following command assumes the staging proxy runs on the same host. Run the service through the site's deployment tooling when a private container network provides the upstream instead. Configure Waitress with the actual immediate TLS proxy IP as trusted_proxy, trusted_proxy_count=1, and trusted_proxy_headers containing x-forwarded-proto and x-forwarded-host. The proxy must remove client-supplied forwarding headers and set its own values. Validate the resulting request scheme and host through the TLS smoke before exposing the route.

```powershell
docker run -d --name sentinel-soc-acceptance --publish 127.0.0.1:5001:5001 --mount source=sentinel-soc-acceptance,target=/var/lib/sentinel --env SENTINEL_SECURE_COOKIE=1 --env SENTINEL_READ_TOKEN --env SENTINEL_INGEST_TOKEN --env SENTINEL_SOURCES_JSON sentinel-soc:acceptance
docker inspect --format '{{.Image}} {{.State.Health.Status}}' sentinel-soc-acceptance
docker exec sentinel-soc-acceptance id -u
```

- Verify effective UID 10001, HTTP 200 for liveness and readiness, and a healthy container. Verify HTTPS and certificate validity at the public hostname, with upstream forwarding configured to preserve the expected host and scheme for origin checks. Confirm the browser cookie is Secure, HttpOnly and SameSite Strict. Check sign-in and logout through TLS, viewer restrictions, and cross-origin rejection.
- Through HTTPS and disposable credentials, verify both scoped token operations and denial for the other scope. Verify startup with rotated staging secrets and rejection of retired tokens. Record status and images without exporting environment values.
- Submit and review a disposable event and record its ID. Back up the live SQLite database with its online backup API into encrypted staging storage. Submit another event after the backup. Stop the container with `docker stop --time 20 sentinel-soc-acceptance` and inspect exit state and logs. Verify HTTPS readiness recovers after replacing the stopped container using a different name, the same image and the original volume. Check that both events and the review persisted. Keep the stopped original for rollback.
- Restore a copy into a separate volume and start a test replacement with the same guarded runtime settings. Verify readiness, event/review counts, and the rollback boundary using the post-backup event. Verify the previous approved image on the retained original volume or its verified copy, then restore staging routing and confirm TLS readiness. Record both image IDs, test commands, verification and rollback time, and any unexpected exit, data loss or errors.

Prefer the documented localhost recovery smoke for rehearsals. It covers Waitress closure and SQLite backup and restore. An executed container and staging acceptance run supplies the deployment gate evidence.