import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.util.*;
import javax.crypto.KeyGenerator;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.interfaces.*;
import org.bouncycastle.jcajce.spec.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Bouncy Castle reader: loads one key or certificate, uses it once, answers with one line of JSON.
 *
 *  Request: 4-byte big-endian length, 1 kind byte (0 who are you, 1 private key, 2 public key, 3 certificate), the file.
 *  It goes through the standard Java interfaces (KeyFactory, CertificateFactory, Signature), as an application would.
 */
public class Reader {
    static final byte[] MESSAGE = "pqc-key-conformance".getBytes(StandardCharsets.US_ASCII);
    static final Provider BC = new BouncyCastleProvider();

    static class Answer {
        String verdict = "reject", step = "load", alg = "", fp = "", error = "", note = "";
        Boolean pair = null;
        int rest = 0;

        String json() {
            return String.format("{\"verdict\":\"%s\",\"step\":\"%s\",\"alg\":\"%s\",\"fp\":\"%s\",\"pair\":%s,\"rest\":%d,\"error\":\"%s\",\"note\":\"%s\"}\n",
                    verdict, step, alg, fp, pair, rest, clean(error), clean(note));
        }
    }

    /** The message alone, without the names of Java classes. */
    static String say(Throwable e) {
        return String.valueOf(e.getMessage()).replaceAll("([a-z]+\\.)+[A-Za-z$]+(Exception|Error): ", "");
    }

    static String clean(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) b.append(c == '"' || c == '\\' ? '\'' : c < 32 || c > 126 ? ' ' : c);
        return b.length() > 500 ? b.substring(0, 500) : b.toString();
    }

    static void fingerprint(PublicKey key, Answer a) throws Exception {
        byte[] raw;
        if (key instanceof MLDSAPublicKey k) { raw = k.getPublicData(); a.alg = k.getParameterSpec().getName(); }
        else if (key instanceof MLKEMPublicKey k) { raw = k.getPublicData(); a.alg = k.getParameterSpec().getName(); }
        else throw new NoSuchAlgorithmException("loaded a key of type " + key.getClass().getSimpleName());
        a.fp = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
    }

    /** Sign and verify, or encapsulate and decapsulate. "own" may be null when there is only a public key. */
    static void use(PrivateKey own, PublicKey pub, Answer a) throws Exception {
        if (pub instanceof MLKEMPublicKey) {
            KeyGenerator g = KeyGenerator.getInstance("ML-KEM", BC);
            g.init(new KEMGenerateSpec(pub, "AES"), new SecureRandom());
            SecretKeyWithEncapsulation sent = (SecretKeyWithEncapsulation) g.generateKey();
            if (own != null) {
                KeyGenerator d = KeyGenerator.getInstance("ML-KEM", BC);
                d.init(new KEMExtractSpec(own, sent.getEncapsulation(), "AES"));
                a.pair = Arrays.equals(sent.getEncoded(), d.generateKey().getEncoded());
            }
            return;
        }
        Signature s = Signature.getInstance("ML-DSA", BC);
        byte[] sig;
        if (own != null) {
            s.initSign(own);
            s.update(MESSAGE);
            sig = s.sign();
        } else {
            sig = new byte[a.alg.endsWith("44") ? 2420 : a.alg.endsWith("65") ? 3309 : 4627];
        }
        s.initVerify(pub);
        s.update(MESSAGE);
        boolean good;
        try { good = s.verify(sig); } catch (SignatureException e) { good = false; }
        if (own != null) a.pair = good;
        else if (good) a.error = "a signature of zeros was accepted";
    }

    static Answer judge(int kind, byte[] file) {
        Answer a = new Answer();
        try {
            PrivateKey own = null;
            PublicKey pub;
            X509Certificate cert = null;
            if (kind == 1) {
                String oid = PrivateKeyInfo.getInstance(file).getPrivateKeyAlgorithm().getAlgorithm().getId();
                own = KeyFactory.getInstance(oid, BC).generatePrivate(new PKCS8EncodedKeySpec(file));
                if (own instanceof MLDSAPrivateKey k) pub = k.getPublicKey();
                else if (own instanceof MLKEMPrivateKey k) pub = k.getPublicKey();
                else throw new NoSuchAlgorithmException("loaded a key of type " + own.getClass().getSimpleName());
            } else if (kind == 2) {
                String oid = SubjectPublicKeyInfo.getInstance(file).getAlgorithm().getAlgorithm().getId();
                pub = KeyFactory.getInstance(oid, BC).generatePublic(new X509EncodedKeySpec(file));
            } else {
                ByteArrayInputStream in = new ByteArrayInputStream(file);
                cert = (X509Certificate) CertificateFactory.getInstance("X.509", BC).generateCertificate(in);
                if (cert == null) throw new CertificateException("no certificate found");
                a.rest = in.available();
                pub = cert.getPublicKey();
                if (pub == null) throw new CertificateException("the certificate's public key could not be read");
            }
            fingerprint(pub, a);
            a.step = "use";
            use(own, pub, a);
            if (cert != null && a.alg.startsWith("ML-DSA")) {
                cert.verify(pub, BC);
                a.pair = true;
            }
            a.verdict = "accept";
            a.step = "done";
        } catch (NoSuchAlgorithmException e) {
            a.verdict = "unsupported";
            a.error = e.toString();
        } catch (StackOverflowError | OutOfMemoryError e) {
            a.verdict = "no_answer";
            a.error = "crashed: " + e;
        } catch (Throwable e) {
            a.verdict = "reject";
            a.error = say(e) + (e.getCause() == null ? "" : " / " + say(e.getCause()));
            // Exceptions that the interfaces declare are an ordinary "no". Anything else gets a note, and the tester keeps notes out of the public results.
            if (!(e instanceof GeneralSecurityException || e instanceof IOException || e instanceof IllegalArgumentException)) a.note = e.toString();
        }
        return a;
    }

    static void serve(Socket socket) {
        try (socket; DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream())); OutputStream out = socket.getOutputStream()) {
            socket.setTcpNoDelay(true);
            while (true) {
                int size = in.readInt();
                int kind = in.readUnsignedByte();
                if (size < 0 || size > 1 << 20) return;
                byte[] file = in.readNBytes(size);
                String reply = kind == 0
                        ? "{\"library\":\"Bouncy Castle\",\"version\":\"" + BC.getVersionStr() + " (Java " + System.getProperty("java.version") + ")\"}\n"
                        : judge(kind, file).json();
                out.write(reply.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (IOException e) {
            // the other side hung up
        }
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(BC);
        try (ServerSocket server = new ServerSocket(7000)) {
            while (true) {
                Socket s = server.accept();
                Thread t = new Thread(() -> serve(s));
                t.setDaemon(true);
                t.start();
            }
        }
    }
}
