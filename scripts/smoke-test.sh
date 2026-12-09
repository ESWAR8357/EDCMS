#!/bin/sh
set -eu
project=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; fi; rm -rf -- "$work"' EXIT
cp -R "$project/public" "$work/"
cd "$work"
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY DATABASE_URL POSTGRES_URL EDCMS_PUBLIC_URL EDCMS_HOSTED
export EDCMS_PORT=18788 ADMIN_PASSWORD='demo-only-test-password'
base="http://127.0.0.1:$EDCMS_PORT"
start() {
  java -Djava.awt.headless=true -jar "$project/target/edcms.jar" >service.log 2>&1 &
  pid=$!
  cnt=0
  until curl -fsS "$base/" -o form.html 2>/dev/null; do
    cnt=$((cnt+1))
    if [ "$cnt" -gt 40 ]; then cat service.log; exit 1; fi
    sleep .2
  done
}
stop() { kill "$pid"; wait "$pid" || :; pid=; }
status() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
csrf_of() { sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$1"; }
wrong_code=FFFFFFFFFFFFFFFFFFFF
start
grep -q 'Verify a certificate' form.html
grep -q 'Admin login' form.html
[ "$(status "$base/verify?code=$wrong_code")" = 404 ]
[ "$(status "$base/admin/pdf/$wrong_code")" = 403 ]
[ "$(status -d 'csrf=bad' "$base/admin/add")" = 403 ]
[ "$(status -H 'Host: bad.example' "$base/")" = 403 ]
curl -fsS -c cookies.txt "$base/admin" -o login.html
nonce=$(csrf_of login.html)
[ "$(status -b cookies.txt -d "csrf=$nonce" -d password=wrong "$base/admin/login")" = 401 ]
[ "$(status -b cookies.txt -c cookies.txt -d "csrf=$nonce" --data-urlencode "password=$ADMIN_PASSWORD" "$base/admin/login")" = 303 ]
curl -fsS -b cookies.txt "$base/admin" -o admin.html
grep -q 'Manage certificates' admin.html
csrf=$(csrf_of admin.html)
[ "$(status -b cookies.txt -d 'csrf=invalid' "$base/admin/add")" = 400 ]
curl -fsS -b cookies.txt -d "csrf=$csrf" --data-urlencode 'name=Sample & Asha' --data-urlencode 'event=Campus Demo Day' --data-urlencode 'date=2026-12-09' "$base/admin/add" -o added.html
code=$(grep -oE '/admin/pdf/[0-9A-F]{20}' added.html | head -1 | cut -d/ -f4)
[ -n "$code" ]
curl -fsS "$base/verify?code=$code" -o verified.html
grep -q 'Verified certificate' verified.html
grep -q 'Sample &amp; Asha' verified.html
! grep -q 'Sample' form.html
curl -fsS -b cookies.txt "$base/admin/pdf/$code" -o sample.pdf
pdftoppm -f 1 -l 1 -r 144 -png -singlefile sample.pdf sample
cat > Decode.java <<'JAVA'
import java.io.File;
import javax.imageio.ImageIO;
import com.google.zxing.*;
import com.google.zxing.common.HybridBinarizer;
class Decode {
    public static void main(String[] args) throws Exception {
        var p=ImageIO.read(new File(args[0]));int w=p.getWidth(),h=p.getHeight();
        System.out.print(new MultiFormatReader().decode(new BinaryBitmap(new HybridBinarizer(new RGBLuminanceSource(w,h,p.getRGB(0,0,w,h,null,0,w))))).getText());
    }
}
JAVA
[ "$(java -cp "$project/target/edcms.jar" Decode.java sample.png)" = "$base/verify?code=$code" ]
printf 'name,event,date\r\n"Ravi, Demo",Campus Demo Day,2026-12-09\r\nDemo Rita,Campus Demo Day,2026-12-10\r\n' > import.csv
printf 'name,event,date\nShouldNotExist,Valid,2026-12-09\nBad Row,Invalid Date,2026-02-30\n' > bad.csv
[ "$(status -b cookies.txt -F "csrf=$csrf" -F csv=@bad.csv "$base/admin/csv")" = 400 ]
curl -fsS -b cookies.txt "$base/admin" -o after-invalid.html
! grep -q 'ShouldNotExist' after-invalid.html
curl -fsS -b cookies.txt -F "csrf=$csrf" -F csv=@import.csv "$base/admin/csv" -o batch.html
grep -q 'Issued 2 certificates' batch.html
grep -q 'Ravi, Demo' batch.html
codes=$(sed -n 's/.*name="codes" value="\([^"]*\)".*/\1/p' batch.html)
curl -fsS -b cookies.txt -d "csrf=$csrf" --data-urlencode "codes=$codes" "$base/admin/zip" -o batch.zip
unzip -t batch.zip | grep -q 'No errors'
[ "$(unzip -Z -1 batch.zip | wc -l)" -eq 2 ]
curl -fsS "$base/legacy" | grep -q 'Certificate verification'
curl -fsS -b cookies.txt -c cookies.txt -d "csrf=$csrf" "$base/admin/logout" -o /dev/null
[ "$(status -b cookies.txt "$base/admin/pdf/$code")" = 403 ]
stop
start
curl -fsS "$base/verify?code=$code" | grep -q 'Sample &amp; Asha'
stop
if EDCMS_HOSTED=true EDCMS_SESSION_SECRET='demo-only-secret-not-for-production' java -jar "$project/target/edcms.jar" > fail.log 2>&1; then exit 1; fi
grep -q 'Hosted mode requires PostgreSQL' fail.log
echo 'PASS: visitor privacy, admin access and logout, CSRF, manual issuance, PDF and QR decoding, invalid code, all-or-nothing CSV, batch ZIP, persistence after restart, legacy route, hosted fail-closed.'
