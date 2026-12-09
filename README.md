# EDCMS · Event Digital Certificate Management System

A small Java 17+ app for event organizers. Enter a participant name, event title, and date to issue a downloadable PDF. The PDF includes a unique ID and a QR code linking to the verifier.

## Run on Windows

1. Open PowerShell in the project folder. You need Java 17 or later. A local Java runtime is read from the .toolchain/jdk folder when present. If target/edcms.jar is not included, Maven is needed to build it.
2. Run .\run.ps1 (if your shell allows scripts), or follow the Java command below.
3. Open **http://127.0.0.1:8787/**. Issue a certificate with example details, then download the PDF.

Manual commands, from the project folder:

    mvn -q package
    java -Djava.awt.headless=true -jar target/edcms.jar

Java only listens on loopback. This app is intended for a single trusted organizer's PC. Store participant details on that PC, not in the code repository. Only share a QR or certificate with the intended recipient. Anyone with the link can see the fields printed on the certificate.

## Set up public QR verification

1. Initialize the issuer once with .\run.ps1 -InitOnly, or:
   
       java -Djava.awt.headless=true -jar target/edcms.jar --init-only

2. Copy the public key from .local/public-key.txt into public/issuer-key.txt. **Never copy .local/issuer.keys.**
3. Deploy the repository root to Vercel as a static site. The vercel.json config serves only public/. No API keys, billing add-ons, database or backend are needed. Make the stable production URL accessible to certificate recipients.
4. Run .\run.ps1 -VerifyBase https://your-project.vercel.app/ or write that URL to .local/verifier-url.txt. The equivalent manual command uses the EDCMS_VERIFY_BASE environment variable followed by the java command above.
5. Issue a new certificate. Open the PDF, scan its QR from a phone and compare the shown fields. A previously downloaded PDF keeps the URL it was printed with.

Without Vercel configured, QR links intentionally point at the local verifier and work only on this PC. The public page verifies signatures using the issuer's public key. It does not host participant records; the details are part of the QR link fragment and are not sent to Vercel. Verification means that the supplied details match an issuer signature, not that the certificate is still valid under an event organizer's later decision. This demo has no revocation system.

## Back up the organizer

Keep an access-controlled backup of .local/issuer.keys and .local/participants.tsv. The reports contain participant names; the key can issue trusted certificates. Do not put either in Git or Vercel. Replacing the public key without migrating trust makes previously issued certificates fail verification.

## Tech

Java HttpServer plus PDFBox and ZXing. The verifier uses the browser's Web Crypto API to check the ES256 signature. It requires HTTPS (or loopback in demo mode). No third-party trackers or scripts.
