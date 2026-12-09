package edcms;

import com.google.zxing.*;
import com.google.zxing.qrcode.QRCodeWriter;
import com.sun.net.httpserver.*;
import org.apache.pdfbox.pdmodel.*;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.graphics.image.LosslessFactory;
import edcms.Store.Entry;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.regex.Pattern;
import java.util.zip.*;
import static java.nio.charset.StandardCharsets.UTF_8;

public final class Main {
    static final boolean HOSTED=Boolean.parseBoolean(System.getenv("EDCMS_HOSTED"));
    static final int PORT=Integer.parseInt(System.getenv().getOrDefault("PORT",System.getenv().getOrDefault("EDCMS_PORT",HOSTED?"3000":"8787")));
    static final String LOCAL="http://127.0.0.1:"+PORT;
    static final SecureRandom RANDOM=new SecureRandom();
    static final Base64.Encoder B64=Base64.getUrlEncoder().withoutPadding();
    static final Semaphore AUTH_CHECKS=new Semaphore(2), BUNDLES=new Semaphore(1);
    static final Pattern CODE=Pattern.compile("[0-9A-F]{20}");
    static final Path PRIVATE=Path.of(".local");
    static final Map<String,String> ASSETS=Map.of("/legacy","legacy.html","/verify.js","verify.js",
        "/portal.js","portal.js","/issuer-key.txt","issuer-key.txt","/style.css","style.css");
    static String password, origin;
    static byte[] secret;
    static Store store;

    public static void main(String[] args) throws Exception {
        if(args.length>0) throw new IllegalArgumentException("Usage: java -jar target/edcms.jar");
        password=System.getenv("ADMIN_PASSWORD");
        String sessionKey=System.getenv("EDCMS_SESSION_SECRET");
        String database=System.getenv().getOrDefault("DATABASE_URL",System.getenv("POSTGRES_URL"));
        String blobToken=System.getenv("BLOB_READ_WRITE_TOKEN");
        if ((HOSTED && password == null) || (password != null && password.length() < 10)) {
            throw new IllegalArgumentException("ADMIN_PASSWORD must contain at least 10 characters.");
        }
        if (HOSTED && (sessionKey == null || sessionKey.length() < 32)) {
            throw new IllegalArgumentException("Set EDCMS_SESSION_SECRET to at least 32 characters.");
        }
        if(password==null) {
            password=random(15);
            System.out.println("Local-only admin password (changes when restarted): "+password);
        }
        secret=sessionKey==null?bytes(32):sessionKey.getBytes(UTF_8);
        if(HOSTED && (database==null||database.isBlank()) && (blobToken==null||blobToken.isBlank())) {
            throw new IllegalArgumentException("Hosted mode requires PostgreSQL or a private Blob store.");
        }
        if(database!=null&&!database.isBlank()) {
            try {store=new Store.Postgres(database);}
            catch(Exception e) {throw new IllegalArgumentException("Invalid PostgreSQL configuration.");}
        } else if(blobToken!=null&&!blobToken.isBlank()) {
            store=new BlobStore(blobToken,System.getenv("BLOB_STORE_ID"));
        } else {
            Files.createDirectories(PRIVATE);
            try {Files.setPosixFilePermissions(PRIVATE,java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));}
            catch(UnsupportedOperationException ignored) {}
            store=new Store.Local(PRIVATE.resolve("certificates-v2.tsv"));
        }
        origin=publicOrigin();
        HttpServer server=HttpServer.create(new InetSocketAddress(HOSTED?"0.0.0.0":"127.0.0.1",PORT),32);
        server.createContext("/",Main::handle);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("EDCMS portal: "+origin+"/");
    }

    static String publicOrigin() {
        String url=System.getenv("EDCMS_PUBLIC_URL");
        String vercel=System.getenv("VERCEL_PROJECT_PRODUCTION_URL");
        if((url==null||url.isBlank())&&HOSTED&&vercel!=null&&!vercel.isBlank())url="https://"+vercel;
        if(url==null||url.isBlank()){if(!HOSTED)return LOCAL;throw new IllegalArgumentException("Set EDCMS_PUBLIC_URL to the stable production HTTPS origin.");}
        try {
            URI uri=URI.create(url);
            if(!"https".equals(uri.getScheme())||uri.getHost()==null||uri.getRawUserInfo()!=null||
                uri.getRawQuery()!=null||uri.getRawFragment()!=null||!Set.of("","/").contains(uri.getRawPath())) throw new IllegalArgumentException();
            return "https://"+uri.getRawAuthority();
        } catch(Exception e){throw new IllegalArgumentException("EDCMS_PUBLIC_URL must be a plain HTTPS origin.");}
    }

    static void handle(HttpExchange x) throws IOException {
        try(x) {
            var h=x.getResponseHeaders();
            h.set("Cache-Control","no-store");h.set("Referrer-Policy","no-referrer");
            h.set("X-Content-Type-Options","nosniff");h.set("X-Frame-Options","DENY");
            h.set("X-Robots-Tag","noindex, nofollow");
            h.set("Content-Security-Policy","default-src 'self'; script-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'");
            try {
                if(!HOSTED && !("127.0.0.1:"+PORT).equals(x.getRequestHeaders().getFirst("Host"))) {
                    respond(x,403,"text/plain","Use "+LOCAL);return;
                }
                route(x);
            } catch(Input e) {
                respond(x,400,"text/html",page("Check your input", "<p role=\"alert\">"+esc(e.getMessage())+"</p><p><a href=\"/admin\">Back to admin</a></p>"));
            } catch(java.sql.SQLException|IOException e) {
                respond(x,503,"text/html",page("Temporarily unavailable","<p>The certificate store could not be reached. Try again shortly.</p>"));
            } catch(Exception e) {
                System.err.println("EDCMS request failed: "+e.getClass().getSimpleName());
                respond(x,500,"text/html",page("Something went wrong","<p>Try again or contact the organizer.</p>"));
            }
        }
    }
    static void route(HttpExchange x) throws Exception {
        String path=x.getRequestURI().getPath(), method=x.getRequestMethod();
        boolean get=method.equals("GET"), post=method.equals("POST");
        if(get&&path.equals("/")) {
            respond(x,200,"text/html",visitor(null,null));return;
        }
        if(get&&path.equals("/health")){respond(x,200,"text/plain","OK");return;}
        if(get&&path.equals("/verify")) {
            rawLimit(x.getRequestURI().getRawQuery(),256);
            String code=normalize(form(x.getRequestURI().getRawQuery()).get("code"));
            Entry result=CODE.matcher(code).matches()?store.get(code):null;
            respond(x,result!=null?200:404,"text/html",visitor(result==null?"No matching certificate. Check the code and try again.":null,result));return;
        }
        if(get&&ASSETS.containsKey(path)) {
            String type=path.endsWith(".js")?"text/javascript":path.endsWith(".css")?"text/css":path.equals("/legacy")?"text/html":"text/plain";
            respond(x,200,type,Files.readString(Path.of("public",ASSETS.get(path))));
            return;
        }
        if(path.equals("/admin/login")&&post) {
            Map<String,String> f=form(body(x,4096));
            String token=cookie(x,"EDCMS_LOGIN");
            if(token.isEmpty()||!same(token,f.getOrDefault("csrf",""))) {
                respond(x,403,"text/html",login(x,"The form expired. Please try signing in again."));return;
            }
            if(!AUTH_CHECKS.tryAcquire()){respond(x,429,"text/plain","Please wait a moment and try again.");return;}
            boolean ok;
            try {Thread.sleep(350); ok=same(password,f.getOrDefault("password",""));} finally{AUTH_CHECKS.release();}
            if(!ok){respond(x,401,"text/html",login(x,"Incorrect password."));return;}
            String unsigned=(Instant.now().getEpochSecond()+28800)+"."+random(20);
            setCookie(x,"EDCMS_ADMIN",unsigned+"."+sign(unsigned),28800);
            setCookie(x,"EDCMS_LOGIN","",0);
            redirect(x,"/admin");return;
        }
        if(path.equals("/admin")||path.startsWith("/admin/")) {
            String session=session(x);
            if(session==null) {
                if(get&&path.equals("/admin"))respond(x,200,"text/html",login(x,null));
                else respond(x,403,"text/html",page("Admin sign-in required","<p><a href=\"/admin\">Open admin sign-in</a></p>"));
                return;
            }
            String csrf=sign("csrf:"+session);
            if(get&&path.equals("/admin")){
                respond(x,200,"text/html",admin(store.list(),csrf,null));return;
            }
            if(post&&path.equals("/admin/logout")){
                requireCsrf(form(body(x,4096)),csrf);setCookie(x,"EDCMS_ADMIN","",0);redirect(x,"/");return;
            }
            if(post&&path.equals("/admin/add")){
                var f=form(body(x,4096));requireCsrf(f,csrf);
                Entry e=entry(f.get("name"),f.get("event"),f.get("date"));
                store.insert(List.of(e));respond(x,200,"text/html",admin(store.list(),csrf,"Certificate issued. Use Download PDF next to its entry."));return;
            }
            if(post&&path.equals("/admin/csv")){
                var f=multipart(x);requireCsrf(f,csrf);
                List<Entry> es=readCsv(f.getOrDefault("csv",""));
                store.insert(es);respond(x,200,"text/html",batch(es,csrf));return;
            }
            if(get&&path.startsWith("/admin/pdf/")) {
                String code=path.substring("/admin/pdf/".length());
                Entry r=CODE.matcher(code).matches()?store.get(code):null;
                if(r==null){respond(x,404,"text/plain","Certificate not found.");return;}
                hFile(x,"certificate-"+code+".pdf");
                send(x,200,"application/pdf",pdf(r));return;
            }
            if(post&&path.equals("/admin/zip")) {
                var f=form(body(x,8192));requireCsrf(f,csrf);
                String[] codes=f.getOrDefault("codes","").split(",");
                if(codes.length>50)throw new Input("Export at most 50 certificates per ZIP.");
                List<Entry> entries=new ArrayList<>();
                for(String code:codes){
                    if(!CODE.matcher(code).matches())throw new Input("Invalid certificate code.");
                    Entry e=store.get(code);if(e==null)throw new Input("Certificate not found.");
                    entries.add(e);
                }
                if(!BUNDLES.tryAcquire()){respond(x,429,"text/plain","Another ZIP is preparing. Try again shortly.");return;}
                try {
                    hFile(x,"certificates.zip"); x.getResponseHeaders().set("Content-Type","application/zip");
                    x.sendResponseHeaders(200,0);
                    try(var zip=new ZipOutputStream(x.getResponseBody())){
                        for(Entry e:entries){zip.putNextEntry(new ZipEntry("certificate-"+e.code()+".pdf"));zip.write(pdf(e));zip.closeEntry();}
                    }
                } finally {BUNDLES.release();}
                return;
            }
        }
        respond(x,404,"text/html",page("Page not found","<p><a href=\"/\">Return to the certificate portal</a></p>"));
    }

    static String page(String title,String body) {
        return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>"+esc(title)
            +" | EDCMS</title><link rel=\"stylesheet\" href=\"/style.css\"><script src=\"/portal.js\" defer></script></head><body><main><nav class=\"topbar\"><a href=\"/\">EDCMS Portal</a><a href=\"/admin\">Admin login</a></nav><p class=\"eyebrow\">Event Digital Certificate Management System</p><h1>"+esc(title)+"</h1>"+body+"</main></body></html>";
    }
    static String visitor(String error,Entry entry) {
        String form="<section class=\"card\"><form action=\"/verify\" method=\"get\"><label for=\"code\">Certificate code</label><input id=\"code\" name=\"code\" placeholder=\"Enter the code printed on the certificate\" maxlength=\"30\" spellcheck=\"false\" autocapitalize=\"characters\" required><button>Verify certificate</button></form></section>";
        String result=error!=null?"<section class=\"card bad\" role=\"status\"><h2>Not verified</h2><p>"+esc(error)+"</p></section>":entry==null?"":"<section class=\"card good\" role=\"status\"><h2>Verified certificate</h2><dl><dt>Participant</dt><dd>"+esc(entry.name())+"</dd><dt>Event</dt><dd>"+esc(entry.event())+"</dd><dt>Event date</dt><dd>"+esc(entry.date())+"</dd><dt>Certificate code</dt><dd><code>"+esc(pretty(entry.code()))+"</code></dd></dl></section>";
        return page("Verify a certificate","<p>Enter the certificate code or scan the QR code printed on the PDF.</p>"+result+form);
    }
    static String login(HttpExchange x,String error) {
        String nonce=random(20);setCookie(x,"EDCMS_LOGIN",nonce,900);
        return page("Admin sign-in","<p>For event organizers only. Visitors can verify certificates without signing in.</p>"
            +(error==null?"":"<p class=\"card bad\" role=\"alert\">"+esc(error)+"</p>")+"<section class=\"card\"><form action=\"/admin/login\" method=\"post\">"+hidden("csrf",nonce)
            +"<label for=\"password\">Admin password</label><input id=\"password\" name=\"password\" type=\"password\" maxlength=\"256\" required autocomplete=\"current-password\"><button>Sign in</button></form></section>");
    }
    static String admin(List<Entry> list,String csrf,String msg) {
        return page("Manage certificates","<div class=\"actions\"><form action=\"/admin/logout\" method=\"post\">"+hidden("csrf",csrf)+"<button>Sign out</button></form><a href=\"/\">Open visitor verification</a></div>"
            +(msg==null?"":"<p role=\"status\" class=\"card good\">"+esc(msg)+"</p>")
            +"<div class=\"panel-grid\"><section class=\"card\"><h2>Issue one certificate</h2><form action=\"/admin/add\" method=\"post\">"+hidden("csrf",csrf)
            +"<label for=\"name\">Participant name</label><input id=\"name\" name=\"name\" maxlength=\"60\" required><label for=\"event\">Event title</label><input id=\"event\" name=\"event\" maxlength=\"80\" required><label for=\"date\">Event date</label><input id=\"date\" name=\"date\" type=\"date\" value=\""+LocalDate.now()+"\" required><button>Issue certificate</button></form></section>"
            +"<section class=\"card\"><h2>Upload a participant list</h2><p>Use a UTF-8 CSV with the header <code>name,event,date</code> and dates like <code>2026-12-09</code>. Up to 50 certificates per upload.</p><form action=\"/admin/csv\" method=\"post\" enctype=\"multipart/form-data\">"+hidden("csrf",csrf)+"<label for=\"csv\">Select CSV file</label><input id=\"csv\" name=\"csv\" type=\"file\" accept=\".csv,text/csv\" required><button>Issue certificates from CSV</button></form></section></div>"
            +"<section class=\"card\"><h2>Issued certificates</h2>"+table(list)+"</section>");
    }
    static String batch(List<Entry> list,String csrf) {
        String codes=String.join(",",list.stream().map(Entry::code).toList());
        return page("Batch issued","<p role=\"status\">Issued "+list.size()+" certificates.</p><div class=\"actions\"><form action=\"/admin/zip\" method=\"post\">"+hidden("csrf",csrf)+hidden("codes",codes)+"<button>Download batch ZIP</button></form><a href=\"/admin\">Back to admin</a></div><section class=\"card\">"+table(list)+"</section>");
    }
    static String table(List<Entry> entries) {
        if(entries.isEmpty())return "<p>No certificates issued yet.</p>";
        var html=new StringBuilder("<div class=\"table-wrap\"><table><thead><tr><th>Participant</th><th>Event</th><th>Date</th><th>Verification code</th><th>PDF</th></tr></thead><tbody>");
        for(Entry e:entries){
            html.append("<tr><td>").append(esc(e.name())).append("</td><td>").append(esc(e.event())).append("</td><td>")
                .append(esc(e.date())).append("</td><td class=\"nowrap\"><a href=\"/verify?code=").append(e.code()).append("\">").append(pretty(e.code()))
                .append("</a></td><td><a href=\"/admin/pdf/").append(e.code()).append("\">Download PDF</a></td></tr>");
        }
        return html.append("</tbody></table></div>").toString();
    }
    static final class Input extends Exception { Input(String msg){super(msg);} }
    static byte[] bytes(int n){byte[] b=new byte[n];RANDOM.nextBytes(b);return b;}
    static String random(int n){return B64.encodeToString(bytes(n));}
    static boolean same(String a,String b){return MessageDigest.isEqual(a.getBytes(UTF_8),b.getBytes(UTF_8));}
    static String sign(String val) throws Exception {
        Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(secret,"HmacSHA256"));
        return B64.encodeToString(mac.doFinal(val.getBytes(UTF_8)));
    }
    static String cookie(HttpExchange x,String key) {
        String h=x.getRequestHeaders().getFirst("Cookie");
        if(h==null||h.length()>8192)return "";
        for(String part:h.split(";")) {
            String p=part.strip();
            if(p.startsWith(key+"=")) return p.substring(key.length()+1);
        } return "";
    }
    static void setCookie(HttpExchange x,String key,String value,int maxAge) {
        String flags="; Path=/admin; HttpOnly; SameSite=Strict; Max-Age="+maxAge+(HOSTED?"; Secure":"");
        x.getResponseHeaders().add("Set-Cookie",key+"="+value+flags);
    }
    static String session(HttpExchange x) throws Exception {
        String token=cookie(x,"EDCMS_ADMIN");
        if(!token.matches("[0-9]{1,12}\\.[A-Za-z0-9_-]{27}\\.[A-Za-z0-9_-]{43}"))return null;
        String[] v=token.split("\\.",3);
        if(Long.parseLong(v[0])<Instant.now().getEpochSecond()||!same(sign(v[0]+"."+v[1]),v[2]))return null;
        return token;
    }
    static void requireCsrf(Map<String,String> f,String csrf) throws Input {
        if(!same(f.getOrDefault("csrf",""),csrf))throw new Input("The form expired. Open the admin page and try again.");
    }
    static String normalize(String input){
        return input==null?"":input.strip().replace("-","").replace(" ","").toUpperCase(Locale.ROOT);
    }
    static String pretty(String text){return text.replaceAll("(.{5})(?!$)","$1-");}
    static String esc(String s){return s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;").replace("'","&#39;");}
    static String hidden(String key,String val){return "<input type=\"hidden\" name=\""+esc(key)+"\" value=\""+esc(val)+"\">";}
    static void rawLimit(String raw,int max) throws Input {if(raw!=null&&raw.length()>max)throw new Input("Input is too long.");}
    static Map<String,String> form(String data) throws Input {
        var map=new HashMap<String,String>();
        if(data==null)return map;
        try {
            for(String p:data.split("&")){
                var bits=p.split("=",2);
                if(bits.length==2) {
                    var k=URLDecoder.decode(bits[0],UTF_8);
                    if(map.put(k,URLDecoder.decode(bits[1],UTF_8))!=null)throw new Input("Duplicate form field.");
                }
            }
        }catch(IllegalArgumentException e){throw new Input("Invalid form encoding.");}
        return map;
    }
    static String body(HttpExchange x,int max) throws IOException,Input {return new String(rawBody(x,max),UTF_8);}
    static byte[] rawBody(HttpExchange x,int max) throws IOException,Input {
        byte[] raw=x.getRequestBody().readNBytes(max+1);
        if(raw.length>max)throw new Input("This upload is too large.");
        return raw;
    }
    static Map<String,String> multipart(HttpExchange x) throws IOException,Input {
        String mime=x.getRequestHeaders().getFirst("Content-Type");
        if(mime==null)throw new Input("Choose a CSV file.");
        var boundary=Pattern.compile("^multipart/form-data;\\s*boundary=\"?([A-Za-z0-9'()+_,./:=?\\-]{1,70})\"?$",Pattern.CASE_INSENSITIVE).matcher(mime);
        if(!boundary.matches())throw new Input("Choose a CSV file.");
        String sep="--"+boundary.group(1);
        final var latin=java.nio.charset.StandardCharsets.ISO_8859_1;
        String raw=new String(rawBody(x,65536),latin);
        if(!raw.startsWith(sep+"\r\n"))throw new Input("Cannot read the uploaded CSV.");
        var fields=new HashMap<String,String>();
        int start=sep.length()+2;
        while(true){
            int end=raw.indexOf("\r\n"+sep,start);
            if(end<0)throw new Input("The upload is incomplete.");
            String part=raw.substring(start,end);
            int headerEnd=part.indexOf("\r\n\r\n");
            if(headerEnd<0||headerEnd>4096)throw new Input("Cannot read the uploaded CSV.");
            var name=Pattern.compile("(?im)^Content-Disposition: form-data;[ \\t]*name=\"(csrf|csv)\"(?:;[^\\r\\n]*)?\\r?$")
                .matcher(part.substring(0,headerEnd));
            if(!name.find())throw new Input("Found an unexpected upload field.");
            byte[] value=part.substring(headerEnd+4).getBytes(latin);
            String decoded;
            try {decoded=UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(value)).toString();}
            catch(java.nio.charset.CharacterCodingException e){throw new Input("Save the CSV as UTF-8.");}
            if(fields.put(name.group(1),decoded)!=null)throw new Input("Duplicate upload field.");
            int next=end+2+sep.length();
            if(raw.startsWith("--",next))break;
            if(!raw.startsWith("\r\n",next))throw new Input("Cannot read the uploaded CSV.");
            start=next+2;
        }
        return fields;
    }
    static List<String> csvLine(String line) throws Input {
        List<String> values=new ArrayList<>();
        var value=new StringBuilder();
        boolean open=false,closed=false;
        for(int i=0;i<line.length();i++){
            char ch=line.charAt(i);
            if(open){
                if(ch!='"'){value.append(ch);continue;}
                if(i+1<line.length()&&line.charAt(i+1)=='"'){value.append('"');i++;continue;}
                open=false;closed=true;
            }else if(ch==','){values.add(value.toString());value.setLength(0);closed=false;}
            else if(ch=='"'&&value.length()==0&&!closed)open=true;
            else if(closed||ch=='"')throw new Input("Invalid CSV quoting.");
            else value.append(ch);
        }
        if(open)throw new Input("CSV quoted fields must be complete on one line.");
        values.add(value.toString());return values;
    }
    static List<Entry> readCsv(String csv) throws Input {
        if(csv.startsWith("\uFEFF"))csv=csv.substring(1);
        String[] lines=csv.split("\\R",-1);
        if(lines.length==0||!csvLine(lines[0]).stream().map(x->x.strip().toLowerCase(Locale.ROOT)).toList()
            .equals(List.of("name","event","date")))throw new Input("The CSV header must be name,event,date.");
        List<Entry> list=new ArrayList<>();
        for(int n=1;n<lines.length;n++){
            if(lines[n].isBlank())continue;
            if(list.size()==50)throw new Input("Upload no more than 50 certificates at once.");
            try {
                List<String> p=csvLine(lines[n]);
                if(p.size()!=3)throw new Input("Expected three columns.");
                list.add(entry(p.get(0),p.get(1),p.get(2)));
            }catch(Input e){throw new Input("CSV row "+(n+1)+": "+e.getMessage());}
        }
        if(list.isEmpty())throw new Input("The CSV contains no participant rows.");
        return list;
    }
    static String field(String val,int max,String label) throws Input {
        if(val==null)val="";
        val=val.strip();
        if(val.isEmpty()||val.length()>max||val.codePoints().anyMatch(cp->Character.isISOControl(cp)||cp==0x2028||cp==0x2029||Character.getType(cp)==Character.FORMAT))
            throw new Input("Enter a valid "+label+" (up to "+max+" characters).");
        return val;
    }
    static Entry entry(String name,String event,String date) throws Input {
        if(date==null||!date.strip().matches("[0-9]{4}-[0-9]{2}-[0-9]{2}"))throw new Input("Enter a valid date as YYYY-MM-DD.");
        LocalDate d;
        try {d=LocalDate.parse(date.strip());if(d.getYear()<1)throw new DateTimeException("Invalid year.");}
        catch(DateTimeException e){throw new Input("Enter a valid date as YYYY-MM-DD.");}
        return new Entry(HexFormat.of().withUpperCase().formatHex(bytes(10)),field(name,60,"participant name"),field(event,80,"event title"),d.toString());
    }
    static void redirect(HttpExchange x,String path) throws IOException {x.getResponseHeaders().set("Location",path);x.sendResponseHeaders(303,-1);}
    static void hFile(HttpExchange x,String name){x.getResponseHeaders().set("Content-Disposition","attachment; filename=\""+name+"\"");}
    static void respond(HttpExchange x,int status,String type,String body) throws IOException {send(x,status,type+"; charset=utf-8",body.getBytes(UTF_8));}
    static void send(HttpExchange x,int status,String type,byte[] body) throws IOException {
        x.getResponseHeaders().set("Content-Type",type);x.sendResponseHeaders(status,body.length);x.getResponseBody().write(body);
    }

    static byte[] pdf(Entry c) throws Exception {
        BufferedImage image=new BufferedImage(1684,1190,BufferedImage.TYPE_INT_RGB);
        Graphics2D g=image.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(new Color(247,250,247));g.fillRect(0,0,1684,1190);
            g.setColor(new Color(18,88,71));g.fillRect(0,0,1684,23);
            g.setStroke(new BasicStroke(3));g.drawRect(55,56,1574,1077);
            centered(g,"EVENT DIGITAL CERTIFICATE MANAGEMENT SYSTEM",120,26,Font.BOLD,1400);
            centered(g,"Certificate of Participation",255,83,Font.BOLD,1450);
            centered(g,"This certifies that",345,42,Font.PLAIN,1320);
            g.setColor(new Color(14,44,40));centered(g,c.name(),465,82,Font.BOLD,1430);
            centered(g,"participated in",544,39,Font.PLAIN,1320);
            centered(g,c.event(),638,66,Font.BOLD,1430);
            centered(g,"Event date: "+c.date(),714,38,Font.PLAIN,1320);
            var qr=new QRCodeWriter().encode(origin+"/verify?code="+c.code(),BarcodeFormat.QR_CODE,272,272,Map.of(EncodeHintType.MARGIN,4));
            int left=(1684-qr.getWidth())/2,top=749;
            g.setColor(Color.WHITE);g.fillRect(left,top,qr.getWidth(),qr.getHeight());g.setColor(Color.BLACK);
            for(int y=0;y<qr.getHeight();y++)for(int xx=0;xx<qr.getWidth();xx++)if(qr.get(xx,y))g.fillRect(left+xx,top+y,1,1);
            centered(g,"Scan to verify or use code: "+pretty(c.code()),1071,27,Font.BOLD,1380);
        } finally {g.dispose();}
        try(PDDocument doc=new PDDocument(); ByteArrayOutputStream out=new ByteArrayOutputStream()){
            PDPage page=new PDPage(new PDRectangle(842,595));doc.addPage(page);
            doc.getDocumentInformation().setTitle("Certificate of Participation");
            try(var stream=new PDPageContentStream(doc,page)){
                stream.drawImage(LosslessFactory.createFromImage(doc,image),0,0,842,595);
            }
            doc.save(out);return out.toByteArray();
        }
    }
    static void centered(Graphics2D g,String label,int y,int size,int weight,int maxWidth) {
        for(int pt=size;pt>=16;pt--){
            g.setFont(new Font("SansSerif",weight,pt));
            int width=g.getFontMetrics().stringWidth(label);
            if(width<=maxWidth||pt==16){g.drawString(label,(1684-width)/2,y);return;}
        }
    }
}
