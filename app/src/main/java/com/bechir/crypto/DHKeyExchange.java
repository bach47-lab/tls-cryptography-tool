package com.bechir.crypto;

import javax.crypto.KeyAgreement;
import javax.crypto.spec.DHParameterSpec;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;

public class DHKeyExchange {

    private KeyPair keyPair;
    private KeyAgreement keyAgreement;

    public DHKeyExchange() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DH");
        keyGen.initialize(2048);
        this.keyPair = keyGen.generateKeyPair();
        this.keyAgreement = KeyAgreement.getInstance("DH");
        this.keyAgreement.init(keyPair.getPrivate());
    }

    public PublicKey getPublicKey() {
        return keyPair.getPublic();
    }

    public byte[] computeSharedSecret(PublicKey otherPublicKey) throws Exception {
        keyAgreement.doPhase(otherPublicKey, true);
        return keyAgreement.generateSecret();
    }

    public DHKeyExchange(PublicKey otherPublicKey) throws Exception {
        DHParameterSpec params = ((javax.crypto.interfaces.DHPublicKey) otherPublicKey).getParams();
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DH");
        keyGen.initialize(params);
        this.keyPair = keyGen.generateKeyPair();
        this.keyAgreement = KeyAgreement.getInstance("DH");
        this.keyAgreement.init(keyPair.getPrivate());
    }
}
