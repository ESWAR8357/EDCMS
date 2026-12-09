package edcms;

import com.google.zxing.*;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.apache.pdfbox.pdmodel.*;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.graphics.image.LosslessFactory;

import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.spec.*;
import java.time.LocalDate;
import java.util.*;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

public final class Main {
    static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    static final Base64.Decoder DECODER = Base64.getUrlDecoder();
    static final int PORT = Integer.parseInt(System.getenv().getOrDefault("EDCMS_PORT", "8787"));
    static final String HOST = "127.0.0.1:" + PORT;
    static final String LOCAL_URL = "http://" + HOST + "/";
    static final Path STATE = Path.of(".local");
    static final Path RECORDS = STATE.resolve("participants.tsv");
    static final Pattern ID = Pattern.compile("[a-f0-9-]{36}");
    static final Map<String,String> ASSETS = Map.of("/verify", "index.html", "/index.html", "index.html",
        "/style.css","style.css","/verify.js","verify.js");
    static final String CSRF = UUID.randomUUID().toString();
    static KeyPair keys;
    static String publicKey;
    static URI verifyBase;

    record Certificate(String id,String participant,String event,String date) {
        byte[] data() {
            return String.join("\n","EDCMS1",id,participant,event,date).getBytes(StandardCharsets.UTF_8);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 1 || (args.length == 1 && !args[0].equals("--init-only")))
            throw new IllegalArgumentException("Usage: java -jar target/edcms.jar [--init-only]");
        Files.createDirectories(STATE);
        try { Files.setPosixFilePermissions(STATE, PosixFilePermissions.fromString("rwx------")); }
        catch (UnsupportedOperationException ignored) { }
        keys = loadKeyPair();
        publicKey = Base64.getEncoder().encodeToString(keys.getPublic().getEncoded());
        Files.writeString(STATE.resolve("public-key.txt"), publicKey + "\n");
        System.out.println("EDCMS_PUBLIC_KEY=" + publicKey);
        if (args.length == 1) return;
        verifyBase = URI.create(System.getenv().getOrDefault("EDCMS_VERIFY_BASE", LOCAL_URL + "verify"));
        if (verifyBase.getHost() == null || verifyBase.getUserInfo() != null || verifyBase.getRawQuery() != null
            || verifyBase.getRawFragment() != null || (!verifyBase.getScheme().equals("https")
            && !verifyBase.toString().equals(LOCAL_URL + "verify"))) {
            throw new IllegalArgumentException("EDCMS_VERIFY_BASE must be a trusted HTTPS URL without a query or fragment.");
        }
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", PORT), 0);
        server.createContext("/", Main::route);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();
        System.out.println("Organizer: " + LOCAL_URL);
        System.out.println("QR verifier: " + verifyBase);
        if (verifyBase.toString().startsWith("http://")) {
            System.out.println("Local demo mode: QR links will only open on this computer. Set EDCMS_VERIFY_BASE to your Vercel URL for scannable public links.");
        }
    }

    static KeyPair loadKeyPair() throws Exception {
        KeyFactory factory = KeyFactory.getInstance("EC");
        Path file = STATE.resolve("issuer.keys");
        if (!Files.exists(file)) {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair = gen.generateKeyPair();
            String contents = ENCODER.encodeToString(pair.getPrivate().getEncoded()) + "\n"
                + ENCODER.encodeToString(pair.getPublic().getEncoded()) + "\n";
            try {
                try {
                    Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                } catch (UnsupportedOperationException e) {
                    Files.createFile(file);
                }
                Files.writeString(file, contents, StandardOpenOption.WRITE);
            } catch (FileAlreadyExistsException ignored) { }
        }
        var lines = Files.readAllLines(file);
        if (lines.size() != 2) throw new IOException("Issuer key file is incomplete. Restore your backup; do not replace an active key.");
        return new KeyPair(factory.generatePublic(new X509EncodedKeySpec(DECODER.decode(lines.get(1)))),
                           factory.generatePrivate(new PKCS8EncodedKeySpec(DECODER.decode(lines.get(0)))));
    }

    static void route(HttpExchange x) throws IOException {
        try (x) {
            x.getResponseHeaders().set("Cache-Control","no-store");
            x.getResponseHeaders().set("X-Content-Type-Options","nosniff");
            x.getResponseHeaders().set("Referrer-Policy","no-referrer");
            x.getResponseHeaders().set("Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
            try {
                if (!HOST.equalsIgnoreCase(x.getRequestHeaders().getFirst("Host"))) {
                    send(x, 403, "text/plain", "Use the organizer address printed in the terminal.");
                    return;
                }
                String path = x.getRequestURI().getPath();
                String method = x.getRequestMethod();
                if (method.equals("GET") && path.equals("/")) {
                    send(x, 200, "text/html", dashboard(""));
                } else if (method.equals("GET") && path.equals("/issuer-key.txt")) {
                    send(x,200,"text/plain",publicKey);
                } else if (method.equals("GET") && ASSETS.containsKey(path)) {
                    String type = path.endsWith(".css") ? "text/css" : path.endsWith(".js") ? "text/javascript" : "text/html";
                    send(x,200,type,Files.readString(Path.of("public",ASSETS.get(path))));
                } else if (method.equals("POST") && path.equals("/issue")) {
                    byte[] raw = x.getRequestBody().readNBytes(8193);
                    if(raw.length > 8192) throw new IllegalArgumentException("Form is too large.");
                    var fields = parse(new String(raw,StandardCharsets.UTF_8));
                    if(!CSRF.equals(fields.get("csrf"))) {
                        send(x,403,"text/plain","Open the organizer page again and retry.");
                        return;
                    }
                    Certificate c = new Certificate(UUID.randomUUID().toString(), field(fields,"participant",60),
                        field(fields,"event",80), LocalDate.parse(fields.getOrDefault("date","")).toString());
                    if(!c.date.matches("\\d{4}-\\d{2}-\\d{2}")) throw new IllegalArgumentException("Enter a four-digit year.");
                    save(c);
                    x.getResponseHeaders().set("Location", "/certificate/" + c.id);
                    x.sendResponseHeaders(303, -1);
                } else if(method.equals("GET") && (path.startsWith("/certificate/") || path.startsWith("/pdf/"))) {
                    String id = path.substring(path.lastIndexOf('/')+1);
                    Certificate c = ID.matcher(id).matches() ? load().stream().filter(a->a.id.equals(id)).findFirst().orElse(null) : null;
                    if(c == null) {send(x,404,"text/plain","Certificate not found."); return;}
                    if(path.startsWith("/pdf/")) {
                        x.getResponseHeaders().set("Content-Disposition","attachment; filename=\"certificate-"+id+".pdf\"");
                        send(x,200,"application/pdf",pdf(c));
                    } else {
                        send(x,200,"text/html",issued(c));
                    }
                } else {
                    send(x,404,"text/plain","Page not found.");
                }
            } catch (IllegalArgumentException | java.time.DateTimeException e) {
                send(x, 400, "text/html", dashboard("Enter a participant name, event title, and a valid date."));
            } catch (Exception e) {
                System.err.println("Request failed: " + e.getClass().getSimpleName());
                send(x, 500, "text/plain", "Could not complete the request. Check the terminal.");
            }
        }
    }
    static Map<String,String> parse(String data) {
        Map<String,String> out = new HashMap<>();
        for(String f : data.split("&")) {
            String[] p=f.split("=",2);
            if(p.length==2) out.put(URLDecoder.decode(p[0],StandardCharsets.UTF_8),URLDecoder.decode(p[1],StandardCharsets.UTF_8));
        }
        return out;
    }
    static String field(Map<String,String> fields, String name, int max) {
        String s=fields.getOrDefault(name,"").strip();
        if(s.isEmpty() || s.length()>max || s.codePoints().anyMatch(cp -> Character.isISOControl(cp)
            || cp==0x2028 || cp==0x2029 || Character.getType(cp)==Character.FORMAT))
            throw new IllegalArgumentException("Invalid field.");
        return s;
    }
    static synchronized void save(Certificate c) throws IOException {
        String line = c.id + "\t" + ENCODER.encodeToString(c.participant.getBytes(StandardCharsets.UTF_8)) + "\t"
            + ENCODER.encodeToString(c.event.getBytes(StandardCharsets.UTF_8)) + "\t" + c.date + "\n";
        Files.writeString(RECORDS,line,StandardOpenOption.CREATE,StandardOpenOption.APPEND);
    }
    static synchronized List<Certificate> load() throws IOException {
        if(!Files.exists(RECORDS)) return List.of();
        List<Certificate> rows = new ArrayList<>();
        for(String line: Files.readAllLines(RECORDS)) {
            String[] p=line.split("\t", -1);
            if(p.length!=4 || !ID.matcher(p[0]).matches()) continue;
            rows.add(new Certificate(p[0],new String(DECODER.decode(p[1]),StandardCharsets.UTF_8),
                new String(DECODER.decode(p[2]),StandardCharsets.UTF_8),p[3]));
        }
        Collections.reverse(rows);
        return rows;
    }
    static String esc(String s){
        return s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;").replace("'","&#39;");
    }
    static String header(String title){
        return "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            + "<title>"+esc(title)+" | EDCMS</title><link href=\"/style.css\" rel=\"stylesheet\"><body><main><p class=\"eyebrow\">EDCMS · Organizer workspace</p><h1>"
            +esc(title)+"</h1>";
    }
    static String dashboard(String error) throws IOException {
        var html = new StringBuilder(header("Event certificates"));
        html.append("<p>Record participants and issue PDF certificates with a unique QR verification link.</p>");
        if(verifyBase.toString().startsWith("http://")) html.append("<p class=\"fine\">Local demo mode: QR links work on this PC only. Set the public verifier URL before issuing real certificates.</p>");
        if(!error.isEmpty()) html.append("<p class=\"card bad\" role=\"alert\">").append(esc(error)).append("</p>");
        html.append("<form class=\"card\" action=\"/issue\" method=\"post\"><h2>Issue certificate</h2><input type=\"hidden\" name=\"csrf\" value=\"")
            .append(CSRF).append("\"><label for=\"participant\">Participant name</label><input id=\"participant\" name=\"participant\" required maxlength=\"60\">")
            .append("<label for=\"event\">Event title</label><input id=\"event\" name=\"event\" required maxlength=\"80\">")
            .append("<label for=\"date\">Event date</label><input type=\"date\" id=\"date\" name=\"date\" required value=\"").append(LocalDate.now()).append("\">")
            .append("<button>Issue certificate</button></form><section class=\"card\"><h2>Issued certificates</h2>");
        var rows=load();
        if(rows.isEmpty()) html.append("<p>No certificates issued yet.</p>");
        else {
            html.append("<div class=\"table-wrap\"><table><thead><tr><th>Participant</th><th>Event</th><th>Event date</th><th>Certificate</th></tr></thead><tbody>");
            for(Certificate c: rows) html.append("<tr><td>").append(esc(c.participant)).append("</td><td>").append(esc(c.event))
                .append("</td><td>").append(esc(c.date)).append("</td><td><a href=\"/certificate/").append(c.id).append("\">Open</a></td></tr>");
            html.append("</tbody></table></div>");
        }
        return html.append("</section></main></body></html>").toString();
    }
    static String issued(Certificate c) throws Exception {
        return header("Certificate issued") + "<section class=\"card good\"><dl><dt>Participant</dt><dd>"+esc(c.participant)
            +"</dd><dt>Event</dt><dd>"+esc(c.event)+"</dd><dt>Event date</dt><dd>"+esc(c.date)
            +"</dd><dt>Certificate ID</dt><dd>"+c.id+"</dd></dl><p><a href=\"/pdf/"+c.id+"\">Download certificate PDF</a></p>"
            +"<p><a rel=\"noreferrer\" href=\""+esc(link(c))+"\">Open QR verification link</a></p></section>"
            +"<p><a href=\"/\">Back to certificates</a></p></main></body></html>";
    }
    static String link(Certificate c) throws Exception {
        Signature s=Signature.getInstance("SHA256withECDSAinP1363Format");
        s.initSign(keys.getPrivate());
        byte[] data=c.data();s.update(data);
        return verifyBase.toASCIIString()+"#cert="+ENCODER.encodeToString(data)+"."+ENCODER.encodeToString(s.sign());
    }
    static byte[] pdf(Certificate c) throws Exception {
        BufferedImage image = new BufferedImage(1684,1190,BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setColor(new Color(247,250,247));g.fillRect(0,0,1684,1190);
        g.setColor(new Color(18,88,71));g.fillRect(0,0,1684,23);
        g.setStroke(new BasicStroke(3));g.drawRect(55,56,1574,1077);
        centered(g,"EVENT DIGITAL CERTIFICATE MANAGEMENT SYSTEM",120,26,Font.BOLD,1400);
        centered(g,"Certificate of Participation",255,83,Font.BOLD,1450);
        centered(g,"This certifies that",345,42,Font.PLAIN,1320);
        g.setColor(new Color(14,44,40));centered(g,c.participant,465,82,Font.BOLD,1430);
        centered(g,"participated in",544,39,Font.PLAIN,1320);
        centered(g,c.event,638,66,Font.BOLD,1430);
        centered(g,"Event date: "+c.date,714,38,Font.PLAIN,1320);
        var qr = new QRCodeWriter().encode(link(c), BarcodeFormat.QR_CODE, 285, 285, Map.of(EncodeHintType.MARGIN,4));
        int left = (1684 - qr.getWidth())/2, top=753;
        g.setColor(Color.WHITE);g.fillRect(left,top,qr.getWidth(),qr.getHeight());
        g.setColor(Color.BLACK);
        for(int y=0;y<qr.getHeight();y++) for(int x=0;x<qr.getWidth();x++) if(qr.get(x,y)) g.fillRect(left+x,top+y,1,1);
        centered(g,"Scan to verify  •  "+c.id,1080,24,Font.PLAIN,1350);
        g.dispose();

        try(PDDocument document=new PDDocument();ByteArrayOutputStream out=new ByteArrayOutputStream()){
            PDPage page = new PDPage(new PDRectangle(842,595));
            document.addPage(page);document.getDocumentInformation().setTitle("Certificate of Participation");
            try(var stream = new PDPageContentStream(document,page)){
                stream.drawImage(LosslessFactory.createFromImage(document,image),0,0,842,595);
            }
            document.save(out); return out.toByteArray();
        }
    }
    static void centered(Graphics2D g,String label,int y,int fontSize,int weight,int maxWidth) {
        for(int size=fontSize;size>=16;size--) {
            g.setFont(new Font("SansSerif",weight,size));
            int width=g.getFontMetrics().stringWidth(label);
            if(width<=maxWidth || size==16) {g.drawString(label,(1684-width)/2,y);break;}
        }
    }
    static void send(HttpExchange x, int status, String type, String body) throws IOException{
        send(x,status,type+"; charset=utf-8",body.getBytes(StandardCharsets.UTF_8));
    }
    static void send(HttpExchange x,int status,String type, byte[] bytes) throws IOException{
        x.getResponseHeaders().set("Content-Type",type);
        x.sendResponseHeaders(status,bytes.length);
        x.getResponseBody().write(bytes);
    }
}
