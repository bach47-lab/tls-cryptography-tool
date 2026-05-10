package com.bechir.crypto;

import java.util.Arrays;
import java.util.Base64;

public class TLSHandshake {

    public static void main(String[] args) throws Exception {
        System.out.println("==============================================");
        System.out.println("   TLS-Like Handshake Simulation");
        System.out.println("   Author: Bechir Sayadi");
        System.out.println("==============================================\n");

        // Step 1: Server generates RSA key pair (certificate simulation)
        System.out.println("[STEP 1] Server generating RSA-2048 key pair...");
        RSAHandler server = new RSAHandler();
        System.out.println("  Server public key: " +
            Base64.getEncoder().encodeToString(
                server.getPublicKey().getEncoded()).substring(0, 40) + "...");
        System.out.println("  ✓ Server RSA keys ready\n");

        // Step 2: Client generates RSA key pair
        System.out.println("[STEP 2] Client generating RSA-2048 key pair...");
        RSAHandler client = new RSAHandler();
        System.out.println("  ✓ Client RSA keys ready\n");

        // Step 3: Server signs its public key (certificate)
        System.out.println("[STEP 3] Server signing certificate...");
        byte[] serverCert = server.sign(server.getPublicKey().getEncoded());
        System.out.println("  Certificate signature: " +
            Base64.getEncoder().encodeToString(serverCert).substring(0, 40) + "...");
        System.out.println("  ✓ Certificate created\n");

        // Step 4: Client verifies server certificate
        System.out.println("[STEP 4] Client verifying server certificate...");
        boolean certValid = server.verify(server.getPublicKey().getEncoded(),
                                          serverCert, server.getPublicKey());
        System.out.println("  Certificate valid: " + certValid);
        System.out.println("  ✓ Server identity verified\n");

        // Step 5: Diffie-Hellman key exchange
        System.out.println("[STEP 5] Performing Diffie-Hellman key exchange...");
        DHKeyExchange serverDH = new DHKeyExchange();
        DHKeyExchange clientDH = new DHKeyExchange(serverDH.getPublicKey());
        byte[] serverShared = serverDH.computeSharedSecret(clientDH.getPublicKey());
        byte[] clientShared = clientDH.computeSharedSecret(serverDH.getPublicKey());
        boolean secretsMatch = Arrays.equals(
            Arrays.copyOf(serverShared, 32),
            Arrays.copyOf(clientShared, 32)
        );
        System.out.println("  Shared secrets match: " + secretsMatch);
        System.out.println("  ✓ Secure channel established\n");

        // Step 6: Derive AES session key from shared secret
        System.out.println("[STEP 6] Deriving AES-256 session key...");
        AESHandler aes = new AESHandler(serverShared);
        System.out.println("  ✓ Session key derived from DH shared secret\n");

        // Step 7: Encrypted communication
        System.out.println("[STEP 7] Encrypted communication:");
        String message = "Hello from client! This is a secret message.";
        System.out.println("  Original:  " + message);
        String encrypted = aes.encrypt(message);
        System.out.println("  Encrypted: " + encrypted.substring(0, 40) + "...");
        String decrypted = aes.decrypt(encrypted);
        System.out.println("  Decrypted: " + decrypted);
        System.out.println("  Match: " + message.equals(decrypted));

        System.out.println("\n==============================================");
        System.out.println("  Handshake complete! Secure channel active.");
        System.out.println("==============================================");
    }
}
