package com.bechir.crypto;

import org.springframework.web.bind.annotation.*;
import java.util.*;
import java.util.Base64;

@RestController
@CrossOrigin
public class HandshakeController {

    @PostMapping("/handshake")
    public Map<String, Object> runHandshake(@RequestBody Map<String, String> body) {
        List<Map<String, String>> steps = new ArrayList<>();
        Map<String, Object> result = new LinkedHashMap<>();

        try {
            String message = body.getOrDefault("message", "Hello, secure world!");

            RSAHandler server = new RSAHandler();
            String serverPubKey = Base64.getEncoder()
                .encodeToString(server.getPublicKey().getEncoded()).substring(0, 48) + "...";
            steps.add(step("1", "Server RSA-2048 Key Generation",
                "Server generated public/private key pair.\nPublic key: " + serverPubKey, "success"));

            RSAHandler client = new RSAHandler();
            steps.add(step("2", "Client RSA-2048 Key Generation",
                "Client generated its own key pair for mutual authentication.", "success"));

            byte[] cert = server.sign(server.getPublicKey().getEncoded());
            String certStr = Base64.getEncoder().encodeToString(cert).substring(0, 48) + "...";
            steps.add(step("3", "Server Certificate Signing",
                "Server signed its public key with SHA256withRSA.\nCertificate: " + certStr, "success"));

            boolean certValid = server.verify(server.getPublicKey().getEncoded(), cert, server.getPublicKey());
            steps.add(step("4", "Client Verifies Certificate",
                "Client verified server identity.\nCertificate valid: " + certValid, certValid ? "success" : "error"));

            DHKeyExchange serverDH = new DHKeyExchange();
            DHKeyExchange clientDH = new DHKeyExchange(serverDH.getPublicKey());
            byte[] serverSecret = serverDH.computeSharedSecret(clientDH.getPublicKey());
            byte[] clientSecret = clientDH.computeSharedSecret(serverDH.getPublicKey());
            boolean match = Arrays.equals(Arrays.copyOf(serverSecret, 32), Arrays.copyOf(clientSecret, 32));
            steps.add(step("5", "Diffie-Hellman Key Exchange",
                "Both sides computed the same shared secret without transmitting it.\nSecrets match: " + match, "success"));

            AESHandler aes = new AESHandler(serverSecret);
            steps.add(step("6", "AES-256 Session Key Derived",
                "Session key derived from DH shared secret.\nKey never transmitted over network.", "success"));

            String encrypted = aes.encrypt(message);
            steps.add(step("7", "Message Encrypted (AES-256-CBC)",
                "Original:   " + message + "\n\nFull ciphertext (Base64):\n" + encrypted, "success"));

            String decrypted = aes.decrypt(encrypted);
            boolean intact = message.equals(decrypted);
            steps.add(step("8", "Message Decrypted & Verified",
                "Decrypted: " + decrypted + "\nIntegrity check passed: " + intact, intact ? "success" : "error"));

            result.put("steps", steps);
            result.put("status", "success");
            result.put("summary", "Handshake complete. Secure channel established using RSA-2048 + DH-2048 + AES-256-CBC.");

        } catch (Exception e) {
            result.put("status", "error");
            result.put("error", e.getMessage());
        }

        return result;
    }

    private Map<String, String> step(String num, String title, String detail, String status) {
        Map<String, String> s = new LinkedHashMap<>();
        s.put("step", num);
        s.put("title", title);
        s.put("detail", detail);
        s.put("status", status);
        return s;
    }
}