package edcms;

import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Private Vercel Blob registry. A conditional replace commits an entire CSV at once. */
final class BlobStore implements Store {
    private static final String PATH = "edcms-certificates-v2.tsv";
    private static final String MIME = "text/tab-separated-values; charset=utf-8";
    private static final int LIMIT = 3_000_000;
    private static final Base64.Encoder ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DEC = Base64.getUrlDecoder();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER).build();
    private final String token, id;
    private final URI readUrl;
    private record State(String etag, List<Entry> rows) {}

    BlobStore(String token, String id) {
        if (id == null || id.isBlank()) {
            var elements = token.split("_", 5);
            if (elements.length != 5) throw new IllegalArgumentException("Missing Blob store ID.");
            id = elements[3];
        }
        this.id = id.replaceFirst("^store_", "");
        if (!this.id.matches("[A-Za-z0-9]{4,64}")) throw new IllegalArgumentException("Invalid Blob store ID.");
        this.token = token.trim();
        readUrl = URI.create("https://" + this.id + ".private.blob.vercel-storage.com/" + PATH + "?cache=0");
    }

    private State read() throws Exception {
        var result = HTTP.send(HttpRequest.newBuilder(readUrl).timeout(Duration.ofSeconds(12))
            .header("Authorization", "Bearer " + token).GET().build(), HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream body = result.body()) {
            if (result.statusCode() == 404) return new State(null, List.of());
            if (result.statusCode() != 200) throw new IOException("Private storage read failed: " + result.statusCode());
            String etag = result.headers().firstValue("etag").orElseThrow(() -> new IOException("Storage version unavailable."));
            byte[] bytes = body.readNBytes(LIMIT + 1);
            if (bytes.length > LIMIT) throw new IOException("Certificate registry exceeds safe size.");
            var rows = new ArrayList<Entry>();
            for (String line : new String(bytes, UTF_8).split("\n")) {
                if (line.isEmpty()) continue;
                String[] p = line.split("\t", -1);
                if(p.length != 4) throw new IOException("Invalid certificate registry.");
                rows.add(new Entry(p[0], new String(DEC.decode(p[1]), UTF_8), new String(DEC.decode(p[2]), UTF_8), p[3]));
            }
            return new State(etag, rows);
        }
    }

    public List<Entry> list() throws Exception {
        var rows = new ArrayList<>(read().rows());
        Collections.reverse(rows);
        return rows;
    }
    public Entry get(String code) throws Exception {
        return read().rows().stream().filter(e -> e.code().equals(code)).findFirst().orElse(null);
    }

    public void insert(List<Entry> entries) throws Exception {
        for(int n=0; n<4; n++) {
            State old = read();
            var codes = new HashSet<String>();
            var all = new ArrayList<>(old.rows());
            all.addAll(entries);
            var lines = new StringBuilder();
            for (Entry e : all) {
                if (!codes.add(e.code())) throw new IOException("Duplicate certificate code.");
                lines.append(e.code()).append('\t').append(ENC.encodeToString(e.name().getBytes(UTF_8))).append('\t')
                    .append(ENC.encodeToString(e.event().getBytes(UTF_8))).append('\t').append(e.date()).append('\n');
            }
            byte[] data = lines.toString().getBytes(UTF_8);
            if (data.length > LIMIT) throw new IOException("Certificate registry exceeds safe size.");
            var request = HttpRequest.newBuilder(URI.create("https://vercel.com/api/blob/?pathname=" + PATH))
                .timeout(Duration.ofSeconds(12)).header("Authorization", "Bearer " + token)
                .header("x-vercel-blob-store-id", id).header("x-api-version", "13")
                .header("x-content-length", Integer.toString(data.length)).header("x-vercel-blob-access", "private")
                .header("x-content-type", MIME).header("x-add-random-suffix", "0")
                .header("x-allow-overwrite", old.etag() == null ? "0" : "1")
                .PUT(HttpRequest.BodyPublishers.ofByteArray(data));
            if(old.etag() != null) request.header("x-if-match", old.etag());
            var result = HTTP.send(request.build(), HttpResponse.BodyHandlers.discarding());
            int status = result.statusCode();
            if(status >= 200 && status < 300) return;
            if(status == 409 || status == 412 || (status == 400 && old.etag() == null && read().etag() != null)) {
                Thread.sleep(35L * (n + 1)); continue;
            }
            throw new IOException("Private storage write failed: " + status);
        }
        throw new IOException("Certificate registry changed repeatedly; retry the batch.");
    }
}
