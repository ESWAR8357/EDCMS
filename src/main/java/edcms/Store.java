package edcms;

import java.io.IOException;
import java.net.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import java.nio.file.*;
import java.sql.*;
import java.util.*;

interface Store {
    record Entry(String code, String name, String event, String date) {}
    List<Entry> list() throws Exception;
    Entry get(String code) throws Exception;
    void insert(List<Entry> entries) throws Exception;

    final class Local implements Store {
        private static final Base64.Encoder enc=Base64.getUrlEncoder().withoutPadding();
        private static final Base64.Decoder dec=Base64.getUrlDecoder();
        private final Path file;
        Local(Path file) {this.file=file;}
        public synchronized List<Entry> list() throws IOException {
            if(!Files.exists(file)) return List.of();
            ArrayList<Entry> rows=new ArrayList<>();
            for(String line:Files.readAllLines(file)) {
                var p=line.split("\t",-1);
                if(p.length!=4) throw new IOException("Invalid certificate data file.");
                rows.add(new Entry(p[0],new String(dec.decode(p[1]),UTF_8),new String(dec.decode(p[2]),UTF_8),p[3]));
            }
            Collections.reverse(rows);return rows;
        }
        public synchronized Entry get(String code) throws IOException {
            return list().stream().filter(e->e.code().equals(code)).findFirst().orElse(null);
        }
        public synchronized void insert(List<Entry> rows) throws IOException {
            var prior=new ArrayList<>(list());Collections.reverse(prior);prior.addAll(rows);
            var codes=new HashSet<String>();
            var text=new StringBuilder();
            for(Entry e:prior) {
                if(!codes.add(e.code())) throw new IOException("Duplicate certificate code.");
                text.append(e.code()).append('\t').append(enc.encodeToString(e.name().getBytes(UTF_8))).append('\t')
                    .append(enc.encodeToString(e.event().getBytes(UTF_8))).append('\t').append(e.date()).append('\n');
            }
            Files.createDirectories(file.getParent());
            Path tmp=Files.createTempFile(file.getParent(),"certs-",".tmp");
            try {
                Files.writeString(tmp,text.toString());
                try {Files.move(tmp,file,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);}
                catch(AtomicMoveNotSupportedException e) {Files.move(tmp,file,StandardCopyOption.REPLACE_EXISTING);}
            } finally {Files.deleteIfExists(tmp);}
        }
    }

    final class Postgres implements Store {
        private final String jdbc;
        private final Properties props=new Properties();
        private boolean schema;
        Postgres(String source) throws Exception {
            URI uri=URI.create(source);
            if(!Set.of("postgresql","postgres").contains(uri.getScheme()) || uri.getHost()==null
                || uri.getRawFragment()!=null || uri.getRawUserInfo()==null ||
                uri.getRawPath()==null || !uri.getRawPath().matches("/[A-Za-z0-9_-]+"))
                throw new IllegalArgumentException("DATABASE_URL must be a postgres connection URL.");
            String[] auth=uri.getRawUserInfo().split(":",2);
            if(auth.length!=2 || auth[0].isEmpty() || auth[1].isEmpty()) throw new IllegalArgumentException("Missing PostgreSQL credentials.");
            props.setProperty("user", URLDecoder.decode(auth[0].replace("+","%2B"),UTF_8));
            props.setProperty("password", URLDecoder.decode(auth[1].replace("+","%2B"),UTF_8));
            props.setProperty("sslmode","verify-full");
            props.setProperty("sslfactory","org.postgresql.ssl.DefaultJavaSSLFactory");
            if(uri.getRawQuery()!=null && Arrays.asList(uri.getRawQuery().split("&")).contains("channel_binding=require"))
                props.setProperty("channelBinding","require");
            props.setProperty("connectTimeout","5");props.setProperty("socketTimeout","10");
            jdbc="jdbc:postgresql://"+uri.getHost()+(uri.getPort()>0?":"+uri.getPort():"")+uri.getRawPath();
            Class.forName("org.postgresql.Driver");
        }
        private Connection connect() throws SQLException {
            Connection c=DriverManager.getConnection(jdbc,props);
            try {ensure(c);return c;} catch(SQLException e) {c.close();throw e;}
        }
        private synchronized void ensure(Connection c) throws SQLException {
            if(schema)return;
            try(Statement s=c.createStatement()) {
                s.executeUpdate("CREATE TABLE IF NOT EXISTS edcms_certificates (code VARCHAR(20) PRIMARY KEY, participant VARCHAR(60) NOT NULL, event VARCHAR(80) NOT NULL, event_on DATE NOT NULL, issued_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL)");
                schema=true;
            }
        }
        public List<Entry> list() throws SQLException {
            var rows=new ArrayList<Entry>();
            try(Connection c=connect(); Statement s=c.createStatement(); ResultSet rs=s.executeQuery(
                "SELECT code,participant,event,event_on FROM edcms_certificates ORDER BY issued_at DESC,code DESC LIMIT 500")) {
                while(rs.next()) rows.add(read(rs));
            } return rows;
        }
        public Entry get(String code) throws SQLException {
            try(Connection c=connect(); PreparedStatement s=c.prepareStatement(
                "SELECT code,participant,event,event_on FROM edcms_certificates WHERE code=?")) {
                s.setString(1,code);
                try(ResultSet rs=s.executeQuery()) {return rs.next()?read(rs):null;}
            }
        }
        private Entry read(ResultSet rs) throws SQLException {
            return new Entry(rs.getString(1),rs.getString(2),rs.getString(3),rs.getString(4));
        }
        public void insert(List<Entry> entries) throws SQLException {
            try(Connection c=connect()) {
                c.setAutoCommit(false);
                try(PreparedStatement s=c.prepareStatement("INSERT INTO edcms_certificates(code,participant,event,event_on) VALUES(?,?,?,?)")) {
                    for(Entry e:entries) {
                        s.setString(1,e.code());s.setString(2,e.name());s.setString(3,e.event());
                        s.setDate(4,java.sql.Date.valueOf(e.date()));s.addBatch();
                    }
                    s.executeBatch();c.commit();
                } catch(SQLException e){c.rollback();throw e;}
            }
        }
    }
}
