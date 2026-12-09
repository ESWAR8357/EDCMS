#!/bin/sh
set -eu
project=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
pid=''
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; fi; rm -rf -- "$work"' EXIT
cp -R "$project/public" "$work/"
cd "$work"
EDCMS_PORT=18787
export EDCMS_PORT
base="http://127.0.0.1:$EDCMS_PORT"
java -Djava.awt.headless=true -jar "$project/target/edcms.jar" > service.log 2>&1 &
pid=$!
i=0
until curl -fsS --noproxy '*' "$base/" -o form.html 2>/dev/null; do
  i=$((i+1)); if [ "$i" -ge 40 ]; then cat service.log; exit 1; fi
  sleep .2
done
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
csrf=$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' form.html)
[ "$(curl -s -w '%{http_code}' -o /dev/null -d csrf=bogus "$base/issue")" = 403 ]
[ "$(curl -s -w '%{http_code}' -o /dev/null -d "csrf=$csrf" "$base/issue")" = 400 ]
[ "$(curl -s -w '%{http_code}' -o /dev/null -H 'Host: attacker.test' "$base/")" = 403 ]
curl -fsS -D response.txt -o /dev/null -d "csrf=$csrf" --data-urlencode 'participant=Sample & Asha' \
  --data-urlencode 'event=Campus Demo Day' --data-urlencode 'date=2026-12-09' "$base/issue"
path=$(sed -n 's/^Location: \(.*\)/\1/p' response.txt | tr -d '\r')
id=$(basename "$path")
[ -n "$id" ]
curl -fsS "$base$path" -o issued.html
curl -fsS "$base/pdf/$id" -o issued.pdf
curl -fsS "$base/verify" | grep -q 'Verify a certificate'
curl -fsS "$base/issuer-key.txt" -o public-key.txt
pdftoppm -f 1 -l 1 -r 144 -png -singlefile issued.pdf issued >/dev/null
cat > Decode.java <<'JAVA'
import java.awt.image.BufferedImage;
import java.io.File;
import javax.imageio.ImageIO;
import com.google.zxing.*;
import com.google.zxing.common.HybridBinarizer;
public class Decode {
    public static void main(String[] args) throws Exception {
        BufferedImage p = ImageIO.read(new File(args[0]));
        int w = p.getWidth(), h = p.getHeight();
        var x = new RGBLuminanceSource(w,h,p.getRGB(0,0,w,h,null,0,w));
        System.out.print(new MultiFormatReader().decode(new BinaryBitmap(new HybridBinarizer(x))).getText());
    }
}
JAVA
java -cp "$project/target/edcms.jar" Decode.java issued.png > qr.txt
VERIFY_PATH="$project/public/verify.js" ID="$id" node <<'NODE'
globalThis.crypto ??= require('node:crypto').webcrypto;
const fs=require('node:fs'), assert=require('node:assert/strict');
const {extract,verifyCertificate}=require(process.env.VERIFY_PATH);
(async()=>{
  const q=fs.readFileSync('qr.txt','utf8').trim(), key=fs.readFileSync('public-key.txt','utf8').trim();
  assert.match(q,/^http:\/\/127\.0\.0\.1:\d+\/verify#cert=/);
  const code=extract(q);
  assert.deepEqual(await verifyCertificate(code,key),{certificateId:process.env.ID,participant:'Sample & Asha',event:'Campus Demo Day',date:'2026-12-09'});
  const tampered=code.replace(/^./, x=>x==='A'?'B':'A');
  assert.equal(await verifyCertificate(tampered,key),null);
  const other=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const otherSpki=Buffer.from(await crypto.subtle.exportKey('spki',other.publicKey)).toString('base64');
  assert.equal(await verifyCertificate(code,otherSpki),null);
  assert.equal(await verifyCertificate('bad',key),null);
})().catch(e=>{console.error(e);process.exitCode=1;});
NODE
curl -fsS "$base/" | grep -q 'Sample &amp; Asha'
kill "$pid"; wait "$pid" || :; pid=''
java -jar "$project/target/edcms.jar" --init-only > second-start.txt
[ "$(sed 's/^EDCMS_PUBLIC_KEY=//' second-start.txt)" = "$(cat public-key.txt)" ]
echo 'PASS: form validation, host and CSRF protections, participant persistence, PDF output, PNG QR decode, browser signature, tamper and wrong-key rejection, and persistent signing key.'
