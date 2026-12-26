import java.io.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Read one file with Bouncy Castle through the standard Java interfaces. Usage: Repro private|public|cert ML-DSA|ML-KEM < file.der */
public class Repro {
    public static void main(String[] args) throws Exception {
        Provider bc = new BouncyCastleProvider();
        byte[] file = System.in.readAllBytes();
        try {
            switch (args[0]) {
                case "private" -> KeyFactory.getInstance(args[1], bc).generatePrivate(new PKCS8EncodedKeySpec(file));
                case "public" -> KeyFactory.getInstance(args[1], bc).generatePublic(new X509EncodedKeySpec(file));
                default -> {
                    X509Certificate c = (X509Certificate) CertificateFactory.getInstance("X.509", bc).generateCertificate(new ByteArrayInputStream(file));
                    PublicKey key = c.getPublicKey();
                    if (key == null) throw new CertificateException("no public key");
                    if (args[1].equals("ML-DSA")) c.verify(key, bc);
                }
            }
            System.out.println("accepted");
        } catch (Exception e) {
            System.out.println("refused: " + e);
            System.exit(1);
        }
    }
}
