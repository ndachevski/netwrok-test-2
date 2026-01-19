import javax.net.ssl.*;
import java.io.*;
import java.security.SecureRandom;

/**
 * SSLHelper.java - Helper class for TLS/SSL encryption
 * Note: For production use, proper certificates should be configured
 */
public class SSLHelper {
    private static SSLContext sslContext;
    private static boolean sslEnabled = false;
    
    /**
     * Initialize SSL context (simplified version)
     * For production, use proper keystore/truststore
     */
    public static void initializeSSL(boolean enable) {
        sslEnabled = enable;
        if (!enable) {
            return;
        }
        
        try {
            // Create SSL context
            sslContext = SSLContext.getInstance("TLS");
            
            // For development: accept all certificates (NOT for production!)
            TrustManager[] trustAllCerts = new TrustManager[] {
                new X509TrustManager() {
                    public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                        return null;
                    }
                    public void checkClientTrusted(
                        java.security.cert.X509Certificate[] certs, String authType) {
                    }
                    public void checkServerTrusted(
                        java.security.cert.X509Certificate[] certs, String authType) {
                    }
                }
            };
            
            sslContext.init(null, trustAllCerts, new SecureRandom());
            
            // Disable hostname verification for development
            HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
            
            System.out.println("SSL/TLS enabled (development mode - not for production!)");
        } catch (Exception e) {
            System.err.println("Failed to initialize SSL: " + e.getMessage());
            System.err.println("Continuing without SSL encryption");
            sslEnabled = false;
        }
    }
    
    /**
     * Create SSL server socket
     */
    public static SSLServerSocket createSSLServerSocket(int port) throws IOException {
        if (!sslEnabled || sslContext == null) {
            throw new IOException("SSL not initialized");
        }
        
        SSLServerSocketFactory factory = sslContext.getServerSocketFactory();
        SSLServerSocket serverSocket = (SSLServerSocket) factory.createServerSocket(port);
        
        // Enable only TLS 1.2 and above
        serverSocket.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
        
        return serverSocket;
    }
    
    /**
     * Create SSL client socket
     */
    public static SSLSocket createSSLSocket(String host, int port) throws IOException {
        if (!sslEnabled || sslContext == null) {
            throw new IOException("SSL not initialized");
        }
        
        SSLSocketFactory factory = sslContext.getSocketFactory();
        SSLSocket socket = (SSLSocket) factory.createSocket(host, port);
        
        // Enable only TLS 1.2 and above
        socket.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
        
        // Start handshake
        socket.startHandshake();
        
        return socket;
    }
    
    public static boolean isSSLEnabled() {
        return sslEnabled;
    }
}

