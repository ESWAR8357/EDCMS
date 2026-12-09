# Event Digital Certificate Management System

One portal, two paths:

- **Visitor**: enter the code printed on a certificate or scan its QR. No sign-in and no public participant list.
- **Admin**: sign in at **/admin**. Issue a certificate manually or upload participant CSV, then download individual PDFs or a ZIP for that upload.

## Run on your PC

Use Java 17 or newer. If the prebuilt target/edcms.jar isn't present, install Maven and run mvn package. Then, from the project directory, run either run.ps1, run.cmd, or:

    java -Djava.awt.headless=true -jar target/edcms.jar

Visit **http://127.0.0.1:8787/**. The program prints a temporary local-only admin password when ADMIN_PASSWORD isn't configured. Set ADMIN_PASSWORD (minimum 10 characters) to keep using the same password. Local records are stored in .local/certificates-v2.tsv. Back it up privately, not in Git. The local demo serves loopback only, so a phone cannot follow its QR. To test local QR on the same PC, copy the QR's URL to the same PC or enter the short code in the portal.

## CSV

Save as UTF-8, exactly three columns:

    name,event,date
    Asha Demo,Campus Demo Day,2026-12-09
    "Ravi, Demo",Campus Demo Day,2026-12-09

Dates use YYYY-MM-DD. Quoted commas and doubled quotes work. Embedded line breaks aren't supported. The admin can upload up to 50 rows with one file; invalid rows return an error before any part of the batch is inserted.

## Hosting on Vercel

The Dockerfile builds and starts the Java application on port 3000. The service requires runtime configuration and either a private Vercel Blob store or PostgreSQL. Do not expose the local file-backed app publicly.

| Variable | Production setting |
| --- | --- |
| EDCMS_HOSTED | true (already set in Docker) |
| PORT | 3000 (already set in Docker) |
| EDCMS_PUBLIC_URL | Stable public HTTPS origin, without a path; otherwise uses VERCEL_PROJECT_PRODUCTION_URL if available |
| ADMIN_PASSWORD | Organizer password, at least 10 characters; a long randomly generated one is recommended |
| EDCMS_SESSION_SECRET | Random secret of at least 32 characters; shared across instances |
| BLOB_READ_WRITE_TOKEN | Connect a dedicated private Vercel Blob store with its read-write token; BLOB_STORE_ID is normally added automatically. |
| DATABASE_URL (alternative) | PostgreSQL URI containing user, password, host and database; POSTGRES_URL is accepted instead. The driver verifies a trusted server certificate. |

PostgreSQL mode automatically creates its table. Private Blob mode commits a whole batch as one conditional write and is intended for small event registries. Use dedicated storage and set secrets in the host's secret dashboard, rather than in the repo. The app won't start without hosted credentials and persistent storage configuration; storage errors during requests do not write to an ephemeral file. Verify that the production URL is publicly available for visitors. On deployed links, anyone who has a valid code can see the name, event, and date shown on the certificate. Avoid opening the portal to real participants until you have approved the hosting and retention arrangements.

## Earlier QR links

The root URL recognizes old signed QR links with a #cert= fragment and opens the legacy verifier. Install the old public verification key in public/issuer-key.txt if the existing deployed build had a key. Never copy the old private issuer key. Old QR codes keep their original hostname and need that hostname to keep serving the legacy route.

## Checking the build

On a Linux development system with Java, Node, curl, pdftoppm and unzip, run scripts/smoke-test.sh after building.
