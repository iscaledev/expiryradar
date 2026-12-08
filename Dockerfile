# Built by .github/workflows/release.yml from the npm bundle: no build step, so one Dockerfile
# serves amd64 and arm64.
FROM gcr.io/distroless/nodejs24-debian13:nonroot
COPY expiryradar.js /app/expiryradar.js
ENTRYPOINT ["/nodejs/bin/node", "/app/expiryradar.js"]
